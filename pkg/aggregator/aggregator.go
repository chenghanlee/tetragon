// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package aggregator

import (
	"errors"
	"fmt"
	"math"
	"time"

	"github.com/cilium/tetragon/api/v1/tetragon"
	"google.golang.org/protobuf/proto"
)

const (
	maxWindowRecords = 10_000
	maxRetainedBytes = 64 << 20
)

var deterministicMarshal = proto.MarshalOptions{Deterministic: true}

type sender interface {
	Send(*tetragon.GetEventsResponse) error
}

type bufferedEvent struct {
	response  *tetragon.GetEventsResponse
	count     uint64
	aggregate bool
}

type Aggregator struct {
	sender sender
	window time.Duration

	windowSet     bool
	windowID      int64
	events        []bufferedEvent
	groupIndex    map[string]int
	retainedBytes int
}

// NewAggregator returns nil when the request does not enable aggregation.
func NewAggregator(sender sender, options *tetragon.AggregationOptions) (*Aggregator, error) {
	if options == nil {
		return nil, nil
	}
	window := 15 * time.Second
	if options.WindowSize != nil {
		if err := options.WindowSize.CheckValid(); err != nil {
			return nil, fmt.Errorf("invalid aggregation window: %w", err)
		}
		window = options.WindowSize.AsDuration()
	}
	if window <= 0 {
		return nil, fmt.Errorf("aggregation window must be positive, got %s", window)
	}
	return &Aggregator{
		sender:     sender,
		window:     window,
		groupIndex: make(map[string]int),
	}, nil
}

// Add preserves input order and groups only eligible, identical file-open events.
func (a *Aggregator) Add(event *tetragon.GetEventsResponse) error {
	if event == nil {
		return errors.New("cannot aggregate a nil event")
	}
	return a.handleEvent(event)
}

// Stop sends the final partial window.
func (a *Aggregator) Stop() error {
	return a.flush()
}

func (a *Aggregator) handleEvent(event *tetragon.GetEventsResponse) error {
	if event.GetAggregationInfo() != nil {
		return errors.New("cannot aggregate an event that already has aggregation_info")
	}
	if event.GetTime() == nil {
		if eligible(event) {
			return errors.New("eligible event has no timestamp")
		}
		return a.flushAndSend(event)
	}
	if err := event.GetTime().CheckValid(); err != nil {
		if eligible(event) {
			return fmt.Errorf("eligible event has an invalid timestamp: %w", err)
		}
		return a.flushAndSend(event)
	}
	windowID := floorWindow(event.GetTime().AsTime().UnixNano(), a.window.Nanoseconds())
	if a.windowSet && windowID != a.windowID {
		if err := a.flush(); err != nil {
			return err
		}
	}
	a.windowSet = true
	a.windowID = windowID
	if !eligible(event) {
		return a.buffer(event, "", false)
	}

	keyEvent := proto.Clone(event).(*tetragon.GetEventsResponse)
	keyEvent.Time = nil
	keyEvent.AggregationInfo = nil
	key, err := deterministicMarshal.Marshal(keyEvent)
	if err != nil {
		return fmt.Errorf("marshal aggregation key: %w", err)
	}
	if index, ok := a.groupIndex[string(key)]; ok {
		if a.events[index].count == math.MaxUint64 {
			return errors.New("aggregation count overflow")
		}
		a.events[index].count++
		return nil
	}
	return a.buffer(event, string(key), true)
}

func (a *Aggregator) buffer(
	event *tetragon.GetEventsResponse,
	key string,
	aggregate bool,
) error {
	if len(a.events) == maxWindowRecords {
		return fmt.Errorf("aggregation window record limit exceeded: %d", maxWindowRecords)
	}
	representative := proto.Clone(event).(*tetragon.GetEventsResponse)
	encoded, err := deterministicMarshal.Marshal(representative)
	if err != nil {
		return fmt.Errorf("marshal aggregation representative: %w", err)
	}
	retained := len(key) + len(encoded)
	if retained > maxRetainedBytes-a.retainedBytes {
		return fmt.Errorf("aggregation retained-byte limit exceeded: %d", maxRetainedBytes)
	}
	if aggregate {
		a.groupIndex[key] = len(a.events)
	}
	a.events = append(a.events, bufferedEvent{
		response:  representative,
		count:     1,
		aggregate: aggregate,
	})
	a.retainedBytes += retained
	return nil
}

func (a *Aggregator) flush() error {
	for index := range a.events {
		event := &a.events[index]
		if event.aggregate {
			event.response.AggregationInfo = &tetragon.AggregationInfo{Count: event.count}
		}
		if err := a.sender.Send(event.response); err != nil {
			return fmt.Errorf("send aggregated response: %w", err)
		}
	}
	a.events = nil
	a.groupIndex = make(map[string]int)
	a.retainedBytes = 0
	return nil
}

func (a *Aggregator) flushAndSend(event *tetragon.GetEventsResponse) error {
	if err := a.flush(); err != nil {
		return err
	}
	a.windowSet = false
	return a.sender.Send(event)
}

func eligible(event *tetragon.GetEventsResponse) bool {
	kprobe := event.GetProcessKprobe()
	return kprobe != nil && kprobe.GetFunctionName() == "security_file_open"
}

func floorWindow(value, width int64) int64 {
	quotient := value / width
	if value < 0 && value%width != 0 {
		quotient--
	}
	return quotient
}
