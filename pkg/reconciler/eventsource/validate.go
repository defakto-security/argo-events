package eventsource

import (
	"context"
	"fmt"

	aev1 "github.com/argoproj/argo-events/pkg/apis/events/v1alpha1"
	"github.com/argoproj/argo-events/pkg/eventsources"
	"github.com/argoproj/argo-events/pkg/eventsources/common/webhook"
)

// ValidateEventSource validates if the eventSource is valid
func ValidateEventSource(eventSource *aev1.EventSource) error {
	recreateTypes := make(map[aev1.EventSourceType]bool)
	for _, esType := range aev1.RecreateStrategyEventSources {
		recreateTypes[esType] = true
	}

	contexts := make(map[string]*aev1.WebhookContext, len(eventSource.Spec.Webhook))
	for name, w := range eventSource.Spec.Webhook {
		w := w
		contexts[name] = &w.WebhookContext
	}
	if err := webhook.ValidateSharedPorts(contexts); err != nil {
		eventSource.Status.MarkSourcesNotProvided("InvalidEventSource", err.Error())
		return err
	}

	servers, _ := eventsources.GetEventingServers(eventSource, nil)

	eventNames := make(map[string]bool)
	rollingUpdates, recreates := 0, 0
	ctx := context.Background()
	for eventType, ss := range servers {
		if _, ok := recreateTypes[eventType]; ok {
			recreates++
		} else {
			rollingUpdates++
		}

		for _, server := range ss {
			eName := server.GetEventName()
			if _, ok := eventNames[eName]; !ok {
				eventNames[eName] = true
			} else {
				// Duplicated event name not allowed in one EventSource, even they are in different EventSourceType.
				eventSource.Status.MarkSourcesNotProvided("InvalidEventSource", fmt.Sprintf("more than one \"%s\" found", eName))
				return fmt.Errorf("more than one %q found in the spec", eName)
			}

			err := server.ValidateEventSource(ctx)
			if err != nil {
				eventSource.Status.MarkSourcesNotProvided("InvalidEventSource", fmt.Sprintf("Invalid spec: %s - %s", server.GetEventSourceName(), server.GetEventName()))
				return err
			}
		}
	}

	if rollingUpdates > 0 && recreates > 0 {
		// We don't allow this as if we use recreate strategy for the deployment it will have downtime
		eventSource.Status.MarkSourcesNotProvided("InvalidEventSource", "Some types of event sources can not be put in one spec")
		return fmt.Errorf("event sources with rolling update and recreate update strategy can not be put together")
	}

	eventSource.Status.MarkSourcesProvided()
	return nil
}
