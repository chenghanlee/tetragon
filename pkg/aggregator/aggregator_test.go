// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package aggregator

import (
	"errors"
	"testing"
	"time"

	"github.com/cilium/tetragon/api/v1/tetragon"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/timestamppb"
)

type recordingSender struct {
	events []*tetragon.GetEventsResponse
	failAt int
}

func (s *recordingSender) Send(event *tetragon.GetEventsResponse) error {
	if s.failAt > 0 && len(s.events)+1 == s.failAt {
		return errors.New("send failed")
	}
	s.events = append(s.events, proto.Clone(event).(*tetragon.GetEventsResponse))
	return nil
}

func openEvent(at time.Time, binary string) *tetragon.GetEventsResponse {
	return &tetragon.GetEventsResponse{
		Time: timestamppb.New(at),
		Event: &tetragon.GetEventsResponse_ProcessKprobe{
			ProcessKprobe: &tetragon.ProcessKprobe{
				FunctionName: "security_file_open",
				Process:      &tetragon.Process{ExecId: "exec-1", Binary: binary},
			},
		},
	}
}

func processEvent(at time.Time) *tetragon.GetEventsResponse {
	return &tetragon.GetEventsResponse{
		Time: timestamppb.New(at),
		Event: &tetragon.GetEventsResponse_ProcessExec{
			ProcessExec: &tetragon.ProcessExec{Process: &tetragon.Process{ExecId: "exec-1"}},
		},
	}
}

func newTestAggregator(t *testing.T, sender sender) *Aggregator {
	t.Helper()
	aggregator, err := NewAggregator(sender, &tetragon.AggregationOptions{
		WindowSize:        durationpb.New(time.Second),
		ChannelBufferSize: 8,
	})
	require.NoError(t, err)
	require.NotNil(t, aggregator)
	return aggregator
}

func TestExactOpenBodiesAggregateAndFinalWindowFlushes(t *testing.T) {
	sender := &recordingSender{}
	aggregator := newTestAggregator(t, sender)
	start := time.Unix(100, 100_000_000)

	require.NoError(t, aggregator.Add(openEvent(start, "/bin/a")))
	require.NoError(t, aggregator.Add(openEvent(start.Add(500*time.Millisecond), "/bin/a")))
	require.NoError(t, aggregator.Stop())

	require.Len(t, sender.events, 1)
	require.Equal(t, uint64(2), sender.events[0].GetAggregationInfo().GetCount())
	require.Equal(t, start.UnixNano(), sender.events[0].GetTime().AsTime().UnixNano())
}

func TestWindowBoundaryAndRetainedDifferenceKeepFirstSeenOrder(t *testing.T) {
	sender := &recordingSender{}
	aggregator := newTestAggregator(t, sender)
	start := time.Unix(100, 100_000_000)

	require.NoError(t, aggregator.Add(openEvent(start, "/bin/a")))
	require.NoError(t, aggregator.Add(openEvent(start.Add(200*time.Millisecond), "/bin/b")))
	require.NoError(t, aggregator.Add(openEvent(start.Add(300*time.Millisecond), "/bin/a")))
	require.NoError(t, aggregator.Add(openEvent(time.Unix(101, 0), "/bin/a")))
	require.NoError(t, aggregator.Stop())

	require.Len(t, sender.events, 3)
	require.Equal(t, "/bin/a", sender.events[0].GetProcessKprobe().GetProcess().GetBinary())
	require.Equal(t, uint64(2), sender.events[0].GetAggregationInfo().GetCount())
	require.Equal(t, "/bin/b", sender.events[1].GetProcessKprobe().GetProcess().GetBinary())
	require.Equal(t, uint64(1), sender.events[1].GetAggregationInfo().GetCount())
	require.Equal(t, time.Unix(101, 0).UnixNano(), sender.events[2].GetTime().AsTime().UnixNano())
}

func TestNonOpenEventsKeepFirstSeenOrder(t *testing.T) {
	sender := &recordingSender{}
	aggregator := newTestAggregator(t, sender)
	start := time.Unix(100, 100_000_000)

	require.NoError(t, aggregator.Add(openEvent(start, "/bin/a")))
	require.NoError(t, aggregator.Add(processEvent(start.Add(100*time.Millisecond))))
	require.NoError(t, aggregator.Add(openEvent(start.Add(200*time.Millisecond), "/bin/a")))
	require.NoError(t, aggregator.Stop())

	require.Len(t, sender.events, 2)
	require.Equal(t, uint64(2), sender.events[0].GetAggregationInfo().GetCount())
	require.NotNil(t, sender.events[1].GetProcessExec())
}

func TestReverseEventWindowStartsANewBatch(t *testing.T) {
	start := time.Unix(100, 100_000_000)
	sender := &recordingSender{}
	aggregator := newTestAggregator(t, sender)

	require.NoError(t, aggregator.Add(openEvent(time.Unix(101, 0), "/bin/a")))
	require.NoError(t, aggregator.Add(openEvent(start, "/bin/a")))
	require.NoError(t, aggregator.Add(openEvent(start.Add(500*time.Millisecond), "/bin/a")))
	require.NoError(t, aggregator.Stop())

	require.Len(t, sender.events, 2)
	require.Equal(t, uint64(1), sender.events[0].GetAggregationInfo().GetCount())
	require.Equal(t, uint64(2), sender.events[1].GetAggregationInfo().GetCount())
	require.Equal(t, start.UnixNano(), sender.events[1].GetTime().AsTime().UnixNano())
}

func TestNestedAggregationFails(t *testing.T) {
	event := openEvent(time.Unix(100, 0), "/bin/a")
	event.AggregationInfo = &tetragon.AggregationInfo{Count: 2}
	aggregator := newTestAggregator(t, &recordingSender{})

	require.Error(t, aggregator.Add(event))
	require.NoError(t, aggregator.Stop())
}

func TestSendFailureIsTerminal(t *testing.T) {
	sender := &recordingSender{failAt: 1}
	aggregator := newTestAggregator(t, sender)

	require.NoError(t, aggregator.Add(openEvent(time.Unix(100, 0), "/bin/a")))
	require.Error(t, aggregator.Stop())
	require.Empty(t, sender.events)
}
