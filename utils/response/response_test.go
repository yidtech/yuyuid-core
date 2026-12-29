package response

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gofiber/fiber/v2"

	"github.com/YIDTech/yuyuid-core/dictionary"
)

func TestRegisterCodeAndErrorForCode(t *testing.T) {
	const codeOrderClosed = "SRV-10-001"
	RegisterCode(codeOrderClosed, http.StatusConflict, "order.closed")
	dictionary.Register(dictionary.LocaleID, map[string]string{"order.closed": "Pesanan {{id}} sudah ditutup."})

	meta, ok := LookupCode(codeOrderClosed)
	if !ok || meta.DefaultStatus != http.StatusConflict {
		t.Fatalf("unexpected meta: %+v ok=%v", meta, ok)
	}

	app := fiber.New(fiber.Config{ErrorHandler: ErrorHandler})
	app.Get("/closed", func(c *fiber.Ctx) error {
		return ErrorForCode(codeOrderClosed, dictionary.Params{"id": "ORD-9"})
	})

	req := httptest.NewRequest(http.MethodGet, "/closed", nil)
	req.Header.Set("Accept-Language", "id")
	resp, err := app.Test(req, -1)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("status = %d, want 409", resp.StatusCode)
	}
	var env struct {
		Schema Schema `json:"schema"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&env)
	if env.Schema.Code != codeOrderClosed || env.Schema.Message != "Pesanan ORD-9 sudah ditutup." {
		t.Fatalf("unexpected schema: %+v", env.Schema)
	}
}

func TestRegisterErrorMapper(t *testing.T) {
	sentinel := errors.New("custom sentinel error")
	mapperMu.Lock()
	orig := append([]ErrorMapper(nil), errorMappers...)
	mapperMu.Unlock()
	t.Cleanup(func() {
		mapperMu.Lock()
		errorMappers = orig
		mapperMu.Unlock()
	})

	RegisterErrorMapper(func(err error) (*APIError, bool) {
		if errors.Is(err, sentinel) {
			return NotFound("general.data.not.found"), true
		}
		return nil, false
	})

	app := fiber.New(fiber.Config{ErrorHandler: ErrorHandler})
	app.Get("/sentinel", func(c *fiber.Ctx) error { return sentinel })

	resp, err := app.Test(httptest.NewRequest(http.MethodGet, "/sentinel", nil), -1)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", resp.StatusCode)
	}
}

func TestAPIErrorWithData(t *testing.T) {
	app := fiber.New(fiber.Config{ErrorHandler: ErrorHandler})
	app.Get("/conflict", func(c *fiber.Ctx) error {
		return Conflict("general.create.conflict").WithData(map[string]any{
			"key":   "checkin.enabled",
			"limit": 1,
		})
	})

	resp, err := app.Test(httptest.NewRequest(http.MethodGet, "/conflict", nil), -1)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("status = %d, want 409", resp.StatusCode)
	}
	var env struct {
		Schema Schema         `json:"schema"`
		Data   map[string]any `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&env); err != nil {
		t.Fatal(err)
	}
	if env.Schema.Code != CodeConflict {
		t.Fatalf("code = %q, want %q", env.Schema.Code, CodeConflict)
	}
	if env.Data["key"] != "checkin.enabled" {
		t.Fatalf("data = %+v, want key=checkin.enabled", env.Data)
	}
}

func TestErrorHandlerSanitizesUnhandledErrors(t *testing.T) {
	app := fiber.New(fiber.Config{ErrorHandler: ErrorHandler})
	app.Get("/boom", func(c *fiber.Ctx) error {
		return errors.New("pq: duplicate key value violates unique constraint secret_idx")
	})

	req := httptest.NewRequest(http.MethodGet, "/boom", nil)
	req.Header.Set("Accept-Language", "id")
	resp, err := app.Test(req, -1)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500", resp.StatusCode)
	}
	var env struct {
		Schema Schema `json:"schema"`
		Data   any    `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&env); err != nil {
		t.Fatal(err)
	}
	if env.Schema.Code != CodeInternal {
		t.Fatalf("code = %q, want %q", env.Schema.Code, CodeInternal)
	}
	if env.Schema.Message != "Terjadi kesalahan internal. Silakan coba lagi nanti." {
		t.Fatalf("unexpected message: %q", env.Schema.Message)
	}
	if env.Data != nil {
		t.Fatalf("expected data=nil, got %v", env.Data)
	}
}

func TestListWithMetaAndOmitEmptyMeta(t *testing.T) {
	app := fiber.New(fiber.Config{ErrorHandler: ErrorHandler})
	app.Get("/plain", func(c *fiber.Ctx) error {
		return List(c, []string{"a"}, map[string]int{"page": 1, "limit": 20, "total": 1}, "general.list.success")
	})
	app.Get("/meta", func(c *fiber.Ctx) error {
		return ListWithMeta(
			c,
			[]string{"a", "b"},
			map[string]int{"page": 1, "limit": 20, "total": 2},
			map[string]any{"status": map[string]int{"active": 1, "inactive": 1}},
			"general.list.success",
		)
	})

	resp, err := app.Test(httptest.NewRequest(http.MethodGet, "/plain", nil), -1)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var plain map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&plain); err != nil {
		t.Fatal(err)
	}
	if _, exists := plain["meta"]; exists {
		t.Fatalf("expected meta omitted when nil, got %+v", plain)
	}

	resp2, err := app.Test(httptest.NewRequest(http.MethodGet, "/meta", nil), -1)
	if err != nil {
		t.Fatal(err)
	}
	defer resp2.Body.Close()
	var withMeta struct {
		Data []string       `json:"data"`
		Meta map[string]any `json:"meta"`
	}
	if err := json.NewDecoder(resp2.Body).Decode(&withMeta); err != nil {
		t.Fatal(err)
	}
	if len(withMeta.Data) != 2 || withMeta.Meta["status"] == nil {
		t.Fatalf("unexpected ListWithMeta response: %+v", withMeta)
	}
}
