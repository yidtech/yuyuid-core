package response

import (
	"net/http"

	"github.com/YIDTech/yuyuid-core/dictionary"
)

type APIError struct {
	Status  int
	Code    string
	Message string
	Params  dictionary.Params
	Fields  map[string]string
	Data    any
}

func (e *APIError) Error() string {
	return e.Message
}

func NewError(status int, code, message string) *APIError {
	return &APIError{
		Status:  status,
		Code:    code,
		Message: message,
	}
}

func (e *APIError) WithFields(fields map[string]string) *APIError {
	e.Fields = fields
	return e
}

func (e *APIError) WithParams(params dictionary.Params) *APIError {
	e.Params = params
	return e
}

// WithData attaches a structured error payload to the response `data` field
// (e.g. conflict details or quota metadata).
func (e *APIError) WithData(data any) *APIError {
	e.Data = data
	return e
}

func BadRequest(message string) *APIError {
	return NewError(http.StatusBadRequest, CodeBadRequest, message)
}

func Unauthorized(message string) *APIError {
	return NewError(http.StatusUnauthorized, CodeUnauthorized, message)
}

func Forbidden(message string) *APIError {
	return NewError(http.StatusForbidden, CodeForbidden, message)
}

func NotFound(message string) *APIError {
	return NewError(http.StatusNotFound, CodeNotFound, message)
}

func Conflict(message string) *APIError {
	return NewError(http.StatusConflict, CodeConflict, message)
}

func UnprocessableEntity(code, message string) *APIError {
	if code == "" {
		code = CodeValidationFailed
	}
	return NewError(http.StatusUnprocessableEntity, code, message)
}

func TooManyRequests(message string) *APIError {
	return NewError(http.StatusTooManyRequests, CodeTooManyRequests, message)
}

func ServiceUnavailable(message string) *APIError {
	return NewError(http.StatusServiceUnavailable, CodeGeneral, message)
}

func Internal(message string) *APIError {
	return NewError(http.StatusInternalServerError, CodeGeneral, message)
}
