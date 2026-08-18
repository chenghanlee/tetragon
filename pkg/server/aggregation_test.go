// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package server

import (
	"context"
	"errors"
	"io"
	"sync"
	"testing"
	"time"

	"github.com/cilium/tetragon/api/v1/tetragon"
	"github.com/cilium/tetragon/pkg/rthooks"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/metadata"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/fieldmaskpb"
	"google.golang.org/protobuf/types/known/timestamppb"
)

type aggregationNotifier struct {
	mu       sync.RWMutex
	listener Listener
	onRemove func(Listener)
}

func (n *aggregationNotifier) AddListener(listener Listener) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.listener = listener
}

func (n *aggregationNotifier) RemoveListener(listener Listener) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.onRemove != nil {
		n.onRemove(listener)
	}
	if n.listener == listener {
		n.listener = nil
	}
}

func (n *aggregationNotifier) NotifyListener(_ any, event *tetragon.GetEventsResponse) {
	n.mu.RLock()
	defer n.mu.RUnlock()
	if n.listener != nil {
		n.listener.Notify(event)
	}
}

type aggregationStream struct {
	ctx    context.Context
	mu     sync.Mutex
	events []*tetragon.GetEventsResponse
}

type aggregationCloser struct {
	err error
}

func (c aggregationCloser) Close() error {
	return c.err
}

func (s *aggregationStream) Send(event *tetragon.GetEventsResponse) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.events = append(s.events, proto.Clone(event).(*tetragon.GetEventsResponse))
	return nil
}

func (s *aggregationStream) SetHeader(metadata.MD) error  { return nil }
func (s *aggregationStream) SendHeader(metadata.MD) error { return nil }
func (s *aggregationStream) SetTrailer(metadata.MD)       {}
func (s *aggregationStream) Context() context.Context     { return s.ctx }
func (s *aggregationStream) SendMsg(any) error            { return nil }
func (s *aggregationStream) RecvMsg(any) error            { return io.EOF }

func TestAggregationDrainsAcceptedEventsAndFlushesOnShutdown(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cleanup := &sync.WaitGroup{}
	notifier := &aggregationNotifier{}
	server := NewServer(ctx, cleanup, notifier, &FakeObserver{}, rthooks.DummyHookRunner{})
	stream := &aggregationStream{ctx: ctx}
	ready := &sync.WaitGroup{}
	ready.Add(1)
	request := &tetragon.GetEventsRequest{
		AggregationOptions: &tetragon.AggregationOptions{
			WindowSize:        durationpb.New(time.Second),
			ChannelBufferSize: 8,
		},
		FieldFilters: []*tetragon.FieldFilter{
			{
				EventSet: []tetragon.EventType{tetragon.EventType_PROCESS_KPROBE},
				Fields: &fieldmaskpb.FieldMask{
					Paths: []string{"process.exec_id", "function_name"},
				},
				Action: tetragon.FieldFilterAction_INCLUDE,
			},
		},
	}
	result := make(chan error, 1)
	go func() {
		result <- server.GetEventsWG(request, stream, nil, ready)
	}()
	ready.Wait()

	event := &tetragon.GetEventsResponse{
		Time: timestamppb.New(time.Unix(100, 100_000_000)),
		Event: &tetragon.GetEventsResponse_ProcessKprobe{
			ProcessKprobe: &tetragon.ProcessKprobe{
				FunctionName: "security_file_open",
				Process:      &tetragon.Process{ExecId: "exec-1"},
			},
		},
	}
	notifier.NotifyListener(nil, event)
	notifier.mu.Lock()
	notifier.onRemove = func(listener Listener) {
		listener.Notify(&tetragon.GetEventsResponse{
			Time: timestamppb.New(time.Unix(100, 100_000_000)),
			Event: &tetragon.GetEventsResponse_ProcessKprobe{
				ProcessKprobe: &tetragon.ProcessKprobe{
					FunctionName: "security_file_open",
					Process:      &tetragon.Process{ExecId: "exec-1"},
				},
			},
		})
	}
	notifier.mu.Unlock()
	cancel()
	require.NoError(t, <-result)
	cleanup.Wait()

	stream.mu.Lock()
	defer stream.mu.Unlock()
	require.Len(t, stream.events, 1)
	require.Equal(t, uint64(2), stream.events[0].GetAggregationInfo().GetCount())
}

func TestListenerOverflowIsTerminal(t *testing.T) {
	listener := &getEventsListener{events: make(chan *tetragon.GetEventsResponse, 1)}
	event := &tetragon.GetEventsResponse{}

	listener.Notify(event)
	listener.Notify(event)

	require.ErrorContains(t, listener.overflowError(), "1")
}

func TestShutdownReturnsWriterCloseFailure(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cleanup := &sync.WaitGroup{}
	notifier := &aggregationNotifier{}
	server := NewServer(ctx, cleanup, notifier, &FakeObserver{}, rthooks.DummyHookRunner{})
	stream := &aggregationStream{ctx: ctx}
	ready := &sync.WaitGroup{}
	ready.Add(1)
	want := errors.New("close failed")
	result := make(chan error, 1)
	go func() {
		result <- server.GetEventsWG(
			&tetragon.GetEventsRequest{},
			stream,
			aggregationCloser{err: want},
			ready,
		)
	}()
	ready.Wait()

	cancel()

	require.ErrorIs(t, <-result, want)
	cleanup.Wait()
}
