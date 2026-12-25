package middleware

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gofiber/fiber/v2"

	"github.com/YIDTech/yuyuid-core/utils/response"
)

type accessLog struct {
	Msg    string `json:"msg"`
	Method string `json:"method"`
	Path   string `json:"path"`
	Status int    `json:"status"`
	Bytes  int    `json:"bytes"`
}

// serveLogged serves GET /x and returns the client response plus the access log
// entries. With logged=false the app runs without RequestLogger, as a baseline.
func serveLogged(t *testing.T, errorHandler fiber.ErrorHandler, logged bool, handlers ...fiber.Handler) (*http.Response, []byte, []accessLog) {
	t.Helper()

	var buf bytes.Buffer
	app := fiber.New(fiber.Config{ErrorHandler: errorHandler})
	if logged {
		app.Use(RequestLogger(slog.New(slog.NewJSONHandler(&buf, nil))))
	}
	app.Get("/x", handlers...)

	res, err := app.Test(httptest.NewRequest(http.MethodGet, "/x", nil))
	if err != nil {
		t.Fatalf("app.Test: %v", err)
	}
	defer func() { _ = res.Body.Close() }()
	body, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}

	var entries []accessLog
	for dec := json.NewDecoder(&buf); dec.More(); {
		var entry accessLog
		if err := dec.Decode(&entry); err != nil {
			t.Fatalf("decode log: %v", err)
		}
		entries = append(entries, entry)
	}
	return res, body, entries
}

func assertAccessLog(t *testing.T, entries []accessLog, status, size int) {
	t.Helper()
	if len(entries) != 1 {
		t.Fatalf("got %d access log entries, want 1: %+v", len(entries), entries)
	}
	want := accessLog{Msg: "request", Method: http.MethodGet, Path: "/x", Status: status, Bytes: size}
	if entries[0] != want {
		t.Errorf("access log = %+v, want %+v", entries[0], want)
	}
}

func TestRequestLoggerStatus(t *testing.T) {
	fail := func(err error) fiber.Handler {
		return func(*fiber.Ctx) error { return err }
	}

	tests := []struct {
		name    string
		handler fiber.Handler
		status  int
		code    string
	}{
		{"200 success", func(c *fiber.Ctx) error {
			return response.OK(c, response.Schema{Message: "ok"}, fiber.Map{"id": 1})
		}, 200, response.CodeSuccess},
		{"401 APIError", fail(response.Unauthorized("denied")), 401, response.CodeUnauthorized},
		{"401 fiber.Error", fail(fiber.NewError(401, "denied")), 401, response.CodeGeneral},
		{"403 APIError", fail(response.Forbidden("denied")), 403, response.CodeForbidden},
		{"403 fiber.Error", fail(fiber.NewError(403, "denied")), 403, response.CodeGeneral},
		{"409 APIError", fail(response.Conflict("exists").WithData(fiber.Map{"id": 1})), 409, response.CodeConflict},
		{"422 APIError", fail(response.UnprocessableEntity("", "invalid").WithFields(map[string]string{"name": "required"})), 422, response.CodeValidationFailed},
		{"500 plain error", fail(errors.New("db password leaked")), 500, response.CodeInternal},
		{"500 fiber.Error", fail(fiber.NewError(500, "boom")), 500, response.CodeGeneral},
		{"502 APIError", fail(response.NewError(502, response.CodeGeneral, "upstream")), 502, response.CodeGeneral},
		{"502 fiber.Error", fail(fiber.NewError(502, "upstream")), 502, response.CodeGeneral},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res, body, entries := serveLogged(t, response.ErrorHandler, true, tt.handler)

			if res.StatusCode != tt.status {
				t.Errorf("client status = %d, want %d", res.StatusCode, tt.status)
			}
			var env response.Envelope
			if err := json.Unmarshal(body, &env); err != nil {
				t.Fatalf("client body %q is not JSON: %v", body, err)
			}
			if env.Schema.Code != tt.code {
				t.Errorf("client code = %q, want %q", env.Schema.Code, tt.code)
			}
			assertAccessLog(t, entries, tt.status, len(body))

			// The client must see exactly what it would without RequestLogger.
			baseRes, baseBody, _ := serveLogged(t, response.ErrorHandler, false, tt.handler)
			if res.StatusCode != baseRes.StatusCode || !bytes.Equal(body, baseBody) {
				t.Errorf("response = %d %s, without logger = %d %s", res.StatusCode, body, baseRes.StatusCode, baseBody)
			}
			if got, want := res.Header.Get("Content-Type"), baseRes.Header.Get("Content-Type"); got != want {
				t.Errorf("content type = %q, without logger = %q", got, want)
			}
		})
	}
}

func TestRequestLoggerErrorFromMiddleware(t *testing.T) {
	deny := func(*fiber.Ctx) error { return response.Forbidden("denied") }
	unreachable := func(*fiber.Ctx) error {
		t.Error("handler ran after middleware returned an error")
		return nil
	}

	res, body, entries := serveLogged(t, response.ErrorHandler, true, deny, unreachable)
	if res.StatusCode != http.StatusForbidden {
		t.Errorf("client status = %d, want 403", res.StatusCode)
	}
	assertAccessLog(t, entries, http.StatusForbidden, len(body))
}

func TestRequestLoggerRunsErrorHandlerOnce(t *testing.T) {
	calls := 0
	errorHandler := func(c *fiber.Ctx, err error) error {
		calls++
		return c.Status(http.StatusTeapot).SendString(err.Error())
	}

	res, body, entries := serveLogged(t, errorHandler, true, func(*fiber.Ctx) error { return errors.New("custom") })
	if calls != 1 {
		t.Errorf("ErrorHandler ran %d times, want 1", calls)
	}
	if res.StatusCode != http.StatusTeapot || string(body) != "custom" {
		t.Errorf("response = %d %q, want 418 %q", res.StatusCode, body, "custom")
	}
	assertAccessLog(t, entries, http.StatusTeapot, len(body))
}

func TestRequestLoggerErrorHandlerFailure(t *testing.T) {
	errorHandler := func(_ *fiber.Ctx, err error) error { return err }
	handler := func(*fiber.Ctx) error { return errors.New("boom") }

	res, body, entries := serveLogged(t, errorHandler, true, handler)
	baseRes, baseBody, _ := serveLogged(t, errorHandler, false, handler)
	if res.StatusCode != http.StatusInternalServerError {
		t.Errorf("client status = %d, want 500", res.StatusCode)
	}
	if res.StatusCode != baseRes.StatusCode || !bytes.Equal(body, baseBody) {
		t.Errorf("response = %d %q, without logger = %d %q", res.StatusCode, body, baseRes.StatusCode, baseBody)
	}
	assertAccessLog(t, entries, http.StatusInternalServerError, len(body))
}
