package middleware

import (
	"log/slog"
	"time"

	"github.com/gofiber/fiber/v2"
)

// RequestLogger writes one access log entry per request.
//
// An error returned by the chain is rendered here through the app's ErrorHandler,
// so the logged status and bytes match what the client receives. The error is then
// consumed (nil is returned) to keep Fiber from running ErrorHandler a second time;
// middleware registered before RequestLogger therefore does not see it.
func RequestLogger(log *slog.Logger) fiber.Handler {
	return func(c *fiber.Ctx) error {
		start := time.Now()

		if err := c.Next(); err != nil {
			// Same fallback as Fiber's own request handler when ErrorHandler fails.
			if handlerErr := c.App().ErrorHandler(c, err); handlerErr != nil {
				_ = c.SendStatus(fiber.StatusInternalServerError)
			}
		}

		log.Info(
			"request",
			"method", c.Method(),
			"url", c.OriginalURL(),
			"ip", c.IP(),
			"latency", time.Since(start),
			"status", c.Response().StatusCode(),
			"path", c.Path(),
			"bytes", len(c.Response().Body()),
			"requestId", c.Locals("requestId"),
		)
		return nil
	}
}
