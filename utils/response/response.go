package response

import (
	"errors"
	"log/slog"
	"sync"

	"github.com/gofiber/fiber/v2"

	"github.com/YIDTech/yuyuid-core/dictionary"
)

// ErrorMapper maps a domain or infrastructure error to a structured *APIError.
// Return (nil, false) to pass through to subsequent mappers.
type ErrorMapper func(err error) (*APIError, bool)

var (
	mapperMu     sync.RWMutex
	errorMappers []ErrorMapper
)

// RegisterErrorMapper registers a project-level error mapper executed by ErrorHandler.
func RegisterErrorMapper(fn ErrorMapper) {
	if fn == nil {
		return
	}
	mapperMu.Lock()
	errorMappers = append(errorMappers, fn)
	mapperMu.Unlock()
}

func Locale(c *fiber.Ctx) dictionary.Locale {
	if v, ok := c.Locals("locale").(dictionary.Locale); ok && dictionary.Has(v) {
		return v
	}
	if lang := dictionary.Locale(c.Get("Accept-Language")); dictionary.Has(lang) {
		return lang
	}
	return dictionary.DefaultLocale
}

func Msg(c *fiber.Ctx, keyOrText string, params dictionary.Params) string {
	return dictionary.T(Locale(c), keyOrText, params)
}

type Schema struct {
	Errors  any    `json:"errors"`
	Message string `json:"message"`
	Code    string `json:"code"`
}

type Envelope struct {
	Schema     Schema `json:"schema"`
	Data       any    `json:"data"`
	Pagination any    `json:"pagination,omitempty"`
	Meta       any    `json:"meta,omitempty"`
}

func JSON(c *fiber.Ctx, status int, env Envelope) error {
	return c.Status(status).JSON(env)
}

func OK(c *fiber.Ctx, s Schema, data any) error {
	code := s.Code
	if code == "" {
		code = CodeSuccess
	}
	msg := Msg(c, s.Message, nil)
	return JSON(c, fiber.StatusOK, Envelope{
		Schema: Schema{
			Errors:  s.Errors,
			Message: msg,
			Code:    code,
		},
		Data: data,
	})
}

func Created(c *fiber.Ctx, data any, message string, params ...dictionary.Params) error {
	return JSON(c, fiber.StatusCreated, Envelope{
		Schema: Schema{
			Message: Msg(c, message, firstParams(params)),
			Code:    CodeSuccess,
		},
		Data: data,
	})
}

func Accepted(c *fiber.Ctx, data any, message string, params ...dictionary.Params) error {
	return JSON(c, fiber.StatusAccepted, Envelope{
		Schema: Schema{
			Message: Msg(c, message, firstParams(params)),
			Code:    CodeSuccess,
		},
		Data: data,
	})
}

func List(c *fiber.Ctx, data any, pagination any, message string, params ...dictionary.Params) error {
	return JSON(c, fiber.StatusOK, Envelope{
		Schema: Schema{
			Code:    CodeSuccess,
			Message: Msg(c, message, firstParams(params)),
		},
		Data:       data,
		Pagination: pagination,
	})
}

// ListWithMeta writes a paginated list envelope that also includes top-level metadata
// (e.g. aggregate counts or totals alongside the page items).
func ListWithMeta(c *fiber.Ctx, data any, pagination any, meta any, message string, params ...dictionary.Params) error {
	return JSON(c, fiber.StatusOK, Envelope{
		Schema: Schema{
			Code:    CodeSuccess,
			Message: Msg(c, message, firstParams(params)),
		},
		Data:       data,
		Pagination: pagination,
		Meta:       meta,
	})
}

func firstParams(params []dictionary.Params) dictionary.Params {
	if len(params) > 0 {
		return params[0]
	}
	return nil
}

func ErrorHandler(c *fiber.Ctx, err error) error {
	if apiErr, ok := errors.AsType[*APIError](err); ok {
		return writeAPIError(c, apiErr)
	}

	mapperMu.RLock()
	mappers := make([]ErrorMapper, len(errorMappers))
	copy(mappers, errorMappers)
	mapperMu.RUnlock()

	for _, mapErr := range mappers {
		if apiErr, matched := mapErr(err); matched && apiErr != nil {
			return writeAPIError(c, apiErr)
		}
	}

	if fe, ok := errors.AsType[*fiber.Error](err); ok {
		return JSON(c, fe.Code, Envelope{
			Schema: Schema{
				Message: fe.Message,
				Code:    CodeGeneral,
			},
			Data: nil,
		})
	}

	slog.Error("unhandled error", "error", err, "path", c.Path(), "requestId", c.Locals("requestId"))
	return JSON(c, fiber.StatusInternalServerError, Envelope{
		Schema: Schema{
			Message: Msg(c, "general.internal.error", nil),
			Code:    CodeInternal,
		},
		Data: nil,
	})
}

func writeAPIError(c *fiber.Ctx, apiErr *APIError) error {
	var errBody any
	if apiErr.Fields != nil {
		errBody = apiErr.Fields
	}
	return JSON(c, apiErr.Status, Envelope{
		Schema: Schema{
			Code:    apiErr.Code,
			Errors:  errBody,
			Message: Msg(c, apiErr.Message, apiErr.Params),
		},
		Data: apiErr.Data,
	})
}
