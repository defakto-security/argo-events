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
	"fmt"
	"sort"
	"strconv"

	aev1 "github.com/argoproj/argo-events/pkg/apis/events/v1alpha1"
)

// ValidateWebhookContext validates a webhook context
func ValidateWebhookContext(context *aev1.WebhookContext) error {
	if context == nil {
		return fmt.Errorf("")
	}
	if context.Endpoint == "" {
		return fmt.Errorf("endpoint can't be empty")
	}
	if context.Port == "" {
		return fmt.Errorf("port can't be empty")
	}
	if context.Port != "" {
		_, err := strconv.Atoi(context.Port)
		if err != nil {
			return fmt.Errorf("failed to parse server port %s. err: %+v", context.Port, err)
		}
	}
	if context.AuthSecret != nil && context.BasicAuth != nil {
		return fmt.Errorf("only one of authSecret or basicAuth can be configured")
	}
	if context.BasicAuth != nil {
		if err := aev1.ValidateBasicAuth(context.BasicAuth); err != nil {
			return fmt.Errorf("invalid basicAuth config, %w", err)
		}
	}
	if context.TLS != nil {
		if context.TLS.Spiffe == nil {
			return fmt.Errorf("tls on a webhook only supports spiffe, use serverCertSecret and serverKeySecret for certificate files")
		}
		if context.ServerCertSecret != nil || context.ServerKeySecret != nil {
			return fmt.Errorf("tls.spiffe cannot be combined with serverCertSecret or serverKeySecret")
		}
		if err := aev1.ValidateTLSConfig(context.TLS); err != nil {
			return err
		}
	}
	return nil
}

// ValidateSharedPorts checks webhooks that run in one EventSource. Webhooks on
// the same port share one server, so they must use the same tls.spiffe rules.
// The keys are the event names, used in the error message.
func ValidateSharedPorts(contexts map[string]*aev1.WebhookContext) error {
	first := map[string]string{} // port -> event name
	for _, name := range sortedKeys(contexts) {
		c := contexts[name]
		if c == nil {
			continue
		}
		prev, ok := first[c.Port]
		if !ok {
			first[c.Port] = name
			continue
		}
		if spiffeSignature(contexts[prev]) != spiffeSignature(c) {
			return fmt.Errorf("webhooks %q and %q share port %s but have different tls.spiffe settings", prev, name, c.Port)
		}
	}
	return nil
}

func sortedKeys(m map[string]*aev1.WebhookContext) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// validateRoute validates a route
func validateRoute(r *Route) error {
	if r == nil {
		return fmt.Errorf("route can't be nil")
	}
	if r.Context == nil {
		return fmt.Errorf("webhook can't be nil")
	}
	if r.Context.TLS != nil {
		if err := ValidateWebhookContext(r.Context); err != nil {
			return err
		}
	}
	if r.StartCh == nil {
		return fmt.Errorf("start channel can't be nil")
	}
	if r.EventSourceName == "" {
		return fmt.Errorf("event source name can't be empty")
	}
	if r.EventName == "" {
		return fmt.Errorf("event name can't be empty")
	}
	if r.Logger == nil {
		return fmt.Errorf("logger can't be nil")
	}
	return nil
}
