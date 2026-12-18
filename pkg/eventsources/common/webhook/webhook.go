/*
Copyright 2018 The Argoproj Authors.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

	http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package webhook

import (
	"context"
	"crypto/subtle"
	"fmt"
	"net/http"
	"sort"
	"strings"

	"github.com/gorilla/mux"
	"go.uber.org/zap"

	"github.com/argoproj/argo-events/pkg/apis/events/v1alpha1"
	eventsourcecommon "github.com/argoproj/argo-events/pkg/eventsources/common"
	metrics "github.com/argoproj/argo-events/pkg/metrics"
	"github.com/argoproj/argo-events/pkg/shared/logging"
	"github.com/argoproj/argo-events/pkg/shared/spiffe"
	sharedutil "github.com/argoproj/argo-events/pkg/shared/util"
)

// NewController returns a webhook controller
func NewController() *Controller {
	return &Controller{
		AllRoutes:            make(map[string]*mux.Route),
		ActiveServerHandlers: make(map[string]*mux.Router),
		RouteActivateChan:    make(chan Router),
		RouteDeactivateChan:  make(chan Router),
	}
}

// NewRoute returns a vanilla route
func NewRoute(hookContext *v1alpha1.WebhookContext, logger *zap.SugaredLogger, eventSourceName, eventName string, metrics *metrics.Metrics) *Route {
	return &Route{
		Context:         hookContext,
		Logger:          logger,
		EventSourceName: eventSourceName,
		EventName:       eventName,
		Active:          false,
		DispatchChan:    make(chan *Dispatch),
		StartCh:         make(chan struct{}),
		StopChan:        make(chan struct{}),
		Metrics:         metrics,
	}
}

func DispatchEvent(route *Route, data []byte, logger *zap.SugaredLogger, writer http.ResponseWriter) {
	logger.Info("dispatching event on route's dispatch channel...")
	successChan := make(chan bool)
	route.DispatchChan <- &Dispatch{Data: data, SuccessChan: successChan}
	if <-successChan {
		logger.Info("successfully dispatched the request to the event bus")
		sharedutil.SendSuccessResponse(writer, "success")
	} else {
		logger.Error("failed to dispatch the request to the event bus")
		sharedutil.SendInternalErrorResponse(writer, "failed to record event")
	}
}

// ProcessRouteStatus processes route status as active and inactive.
func ProcessRouteStatus(ctrl *Controller) {
	for {
		select {
		case router := <-ctrl.RouteActivateChan:
			// start server if it has not been started on this port
			router.GetRoute().StartErr = startServer(router, ctrl)
			// to allow route process incoming requests
			router.GetRoute().StartCh <- struct{}{}

		case router := <-ctrl.RouteDeactivateChan:
			router.GetRoute().Active = false
		}
	}
}

// parseBearerAuthorization returns the token of an "Authorization: Bearer <token>" header.
// The scheme is matched case-insensitively, as HTTP authentication schemes require.
func parseBearerAuthorization(authHeader string) (string, bool) {
	parts := strings.Fields(authHeader)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		return "", false
	}
	return parts[1], true
}

// serverTLSConfig builds the SPIFFE TLS config of a server. Tests replace it.
var serverTLSConfig = spiffe.ServerTLSConfig

// spiffeSignature identifies the SPIFFE caller rules of a route. It is empty
// for a route that does not use spiffe.
func spiffeSignature(c *v1alpha1.WebhookContext) string {
	if c.TLS == nil || c.TLS.Spiffe == nil {
		return ""
	}
	ids := append([]string(nil), c.TLS.Spiffe.PeerSpiffeIDs...)
	sort.Strings(ids)
	return c.TLS.Spiffe.SocketPath + "\n" + strings.Join(ids, "\n")
}

// buildSpiffeTLS builds the SPIFFE TLS config of a route. It runs in the
// route's own goroutine, because the first call can wait up to 30 seconds for
// the Workload API and must not hold up other routes.
func buildSpiffeTLS(route *Route) error {
	if spiffeSignature(route.Context) == "" {
		return nil
	}
	c, err := serverTLSConfig(route.Context.TLS.Spiffe)
	if err != nil {
		return fmt.Errorf("failed to build the SPIFFE TLS config for port %s: %w", route.Context.Port, err)
	}
	route.spiffeTLS = c
	return nil
}

// starts a http server. It returns an error, and registers nothing, when the
// route cannot be served safely.
func startServer(router Router, controller *Controller) error {
	route := router.GetRoute()
	sig := spiffeSignature(route.Context)

	// The SPIFFE TLS config was built by the route before it asked for activation.
	spiffeTLS := route.spiffeTLS
	if sig != "" && spiffeTLS == nil {
		return fmt.Errorf("the SPIFFE TLS config for port %s was not built", route.Context.Port)
	}

	// start a http server only if no other configuration previously started the server on given port
	Lock.Lock()
	defer Lock.Unlock()
	if controller.ServerSpiffeSignatures == nil {
		controller.ServerSpiffeSignatures = map[string]string{}
	}
	// One server answers every route on a port, so all routes on it must use the
	// same SPIFFE rules. A route must never be served with weaker rules than it asks for.
	if _, ok := controller.ActiveServerHandlers[route.Context.Port]; ok {
		if got := controller.ServerSpiffeSignatures[route.Context.Port]; got != sig {
			return fmt.Errorf("port %s is already served with different tls.spiffe settings, all webhooks on one port must use the same tls.spiffe or none", route.Context.Port)
		}
	}
	if _, ok := controller.ActiveServerHandlers[route.Context.Port]; !ok {
		handler := mux.NewRouter()
		server := &http.Server{
			Addr:    fmt.Sprintf(":%s", route.Context.Port),
			Handler: handler,
		}

		controller.ActiveServerHandlers[route.Context.Port] = handler
		controller.ServerSpiffeSignatures[route.Context.Port] = sig

		// start http server
		go func() {
			switch {
			case spiffeTLS != nil:
				server.TLSConfig = spiffeTLS
				// The certificate comes from the SVID, so the file names are empty.
				err := server.ListenAndServeTLS("", "")
				if err != nil {
					route.Logger.With("port", route.Context.Port).Errorw("failed to listen and serve with SPIFFE TLS", zap.Error(err))
				}
			case route.Context.ServerCertSecret != nil && route.Context.ServerKeySecret != nil:
				certPath, err := sharedutil.GetSecretVolumePath(route.Context.ServerCertSecret)
				if err != nil {
					route.Logger.Errorw("failed to get cert path in mounted volume", "error", err)
					return
				}
				keyPath, err := sharedutil.GetSecretVolumePath(route.Context.ServerKeySecret)
				if err != nil {
					route.Logger.Errorw("failed to get key path in mounted volume", "error", err)
					return
				}
				err = server.ListenAndServeTLS(certPath, keyPath)
				if err != nil {
					route.Logger.With("port", route.Context.Port).Errorw("failed to listen and serve with TLS configured", zap.Error(err))
				}
			default:
				err := server.ListenAndServe()
				if err != nil {
					route.Logger.With("port", route.Context.Port).Errorw("failed to listen and serve", zap.Error(err))
				}
			}
		}()
	}

	handler := controller.ActiveServerHandlers[route.Context.Port]

	routeName := route.Context.Port + route.Context.Endpoint
	r := handler.GetRoute(routeName)
	if r == nil {
		r = handler.NewRoute().Name(routeName)
		r = r.Path(route.Context.Endpoint)
		r.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			if route.Context.AuthSecret != nil {
				token, err := sharedutil.GetSecretFromVolume(route.Context.AuthSecret)
				if err != nil {
					route.Logger.Errorw("failed to get auth secret from volume", "error", err)
					sharedutil.SendInternalErrorResponse(writer, "Error loading auth token")
					return
				}
				authToken, ok := parseBearerAuthorization(request.Header.Get("Authorization"))
				if !ok {
					route.Logger.Error("invalid auth header")
					sharedutil.SendResponse(writer, http.StatusUnauthorized, "Invalid Authorization Header")
					return
				}
				if subtle.ConstantTimeCompare([]byte(authToken), []byte(token)) != 1 {
					route.Logger.Error("invalid auth token")
					sharedutil.SendResponse(writer, http.StatusUnauthorized, "Invalid Auth token")
					return
				}
			}
			if route.Context.BasicAuth != nil {
				username, err := sharedutil.GetSecretFromVolume(route.Context.BasicAuth.Username)
				if err != nil {
					route.Logger.Errorw("failed to get basic auth username from volume", "error", err)
					sharedutil.SendInternalErrorResponse(writer, "Error loading basic auth username")
					return
				}
				password, err := sharedutil.GetSecretFromVolume(route.Context.BasicAuth.Password)
				if err != nil {
					route.Logger.Errorw("failed to get basic auth password from volume", "error", err)
					sharedutil.SendInternalErrorResponse(writer, "Error loading basic auth password")
					return
				}
				gotUsername, gotPassword, ok := request.BasicAuth()
				if !ok ||
					subtle.ConstantTimeCompare([]byte(gotUsername), []byte(username)) != 1 ||
					subtle.ConstantTimeCompare([]byte(gotPassword), []byte(password)) != 1 {
					route.Logger.Error("invalid basic auth credentials")
					sharedutil.SendResponse(writer, http.StatusUnauthorized, "Invalid Basic Auth credentials")
					return
				}
			}
			if request.Header.Get("Authorization") != "" {
				// Auth secret stops here
				request.Header.Set("Authorization", "*** Masked Auth Secret ***")
			}
			router.HandleRoute(writer, request)
		})
	}

	healthCheckRouteName := route.Context.Port + "/health"
	healthCheckRoute := handler.GetRoute(healthCheckRouteName)
	if healthCheckRoute == nil {
		healthCheckRoute = handler.NewRoute().Name(healthCheckRouteName)
		healthCheckRoute = healthCheckRoute.Path("/health")
		healthCheckRoute.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			sharedutil.SendSuccessResponse(writer, "OK")
		})
	}

	return nil
}

// activateRoute activates a route to process incoming requests
func activateRoute(router Router, controller *Controller) error {
	route := router.GetRoute()
	// Build the SPIFFE TLS config first. On failure the route is never sent for activation.
	if err := buildSpiffeTLS(route); err != nil {
		return err
	}
	// change status of route as a active route
	controller.RouteActivateChan <- router

	// wait for any route to become ready
	// if this is the first route that is added for a server, then controller will
	// start a http server before marking the route as ready
	<-route.StartCh

	if route.StartErr != nil {
		return route.StartErr
	}

	route.Active = true
	route.Logger.With(logging.LabelPort, route.Context.Port, logging.LabelEndpoint, route.Context.Endpoint).Info("route is activated")
	return nil
}

// manageRouteChannels consumes data from route's data channel and stops the processing when the event source is stopped/removed
func manageRouteChannels(router Router, dispatch func([]byte, ...eventsourcecommon.Option) error) {
	route := router.GetRoute()
	logger := route.Logger
	for {
		select {
		case dispatchStruct := <-route.DispatchChan:
			logger.Info("new event received, dispatching it...")
			if err := dispatch(dispatchStruct.Data); err != nil {
				logger.Errorw("failed to send event", zap.Error(err))
				dispatchStruct.SuccessChan <- false
				route.Metrics.EventProcessingFailed(route.EventSourceName, route.EventName)
				continue
			}
			dispatchStruct.SuccessChan <- true

		case <-route.StopChan:
			logger.Info("event source is stopped")
			return
		}
	}
}

// ManagerRoute manages the lifecycle of a route
func ManageRoute(ctx context.Context, router Router, controller *Controller, dispatch func([]byte, ...eventsourcecommon.Option) error) error {
	route := router.GetRoute()

	logger := route.Logger

	// in order to process a route, it needs to go through
	// 1. validation - basic configuration checks
	// 2. activation - associate http handler if not done previously
	// 3. post start operations - operations that must be performed after route has been activated and ready to process requests
	// 4. consume data from route's data channel
	// 5. post stop operations - operations that must be performed after route is inactivated

	logger.Info("validating the route...")
	if err := validateRoute(router.GetRoute()); err != nil {
		logger.Error("route is invalid, won't initialize it", zap.Error(err))
		return err
	}

	logger.Info("listening to payloads for the route...")
	go manageRouteChannels(router, dispatch)

	defer func() {
		route.StopChan <- struct{}{}
	}()

	logger.Info("activating the route...")
	if err := activateRoute(router, controller); err != nil {
		logger.Errorw("failed to activate the route", zap.Error(err))
		return err
	}

	logger.Info("running operations post route activation...")
	if err := router.PostActivate(); err != nil {
		logger.Errorw("error occurred while performing post route activation operations", zap.Error(err))
		return err
	}

	<-ctx.Done()
	logger.Info("connection is closed by client")

	logger.Info("marking route as inactive")
	controller.RouteDeactivateChan <- router

	logger.Info("running operations post route inactivation...")
	if err := router.PostInactivate(); err != nil {
		logger.Errorw("error occurred while running operations post route inactivation", zap.Error(err))
	}

	return nil
}
