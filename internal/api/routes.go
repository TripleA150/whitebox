package api

import (
	"log/slog"
	"net/http"
	"os"
	"strconv"

	"github.com/gin-contrib/pprof"
	"github.com/gin-gonic/gin"

	v1 "github.com/quyxishi/whitebox/internal/api/v1"
	"github.com/quyxishi/whitebox/internal/api/v1/probe"
	mlog "github.com/quyxishi/whitebox/internal/log"
	"github.com/quyxishi/whitebox/internal/metrics"
)

func (srv *Server) RegisterRoutes() http.Handler {
	r := gin.New()

	if mlog.Enabled(slog.LevelDebug) {
		r.Use(gin.LoggerWithConfig(gin.LoggerConfig{
			// ctx carries the credentials of the vpn
			SkipQueryString: true,
		}))
	}

	r.Use(v1.GlobalErrorHandler())

	probe.RegisterRoutes(&r.RouterGroup, probe.NewProbeHandler(srv.configWrapper, srv.pool))
	r.GET("/metrics", gin.WrapH(metrics.Handler()))
	r.NoRoute(v1.NotFoundHandler())

	if v, _ := strconv.ParseBool(os.Getenv("WHITEBOX_EXPOSE_PPROF")); v {
		pprof.Register(r)
	}

	return r
}
