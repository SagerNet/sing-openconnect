package openconnect

import (
	"slices"
	"sync"

	"github.com/sagernet/sing/common/buf"
)

type dataPacketWriter struct {
	access    sync.Mutex
	writable  *sync.Cond
	available int
	queue     chan *dataPacketWrite
	closed    bool
	done      chan struct{}
}

type dataPacketWrite struct {
	session clientSession
	packets []*buf.Buffer
	result  chan error
}

func newDataPacketWriter(capacity int) *dataPacketWriter {
	writer := &dataPacketWriter{
		available: capacity,
		queue:     make(chan *dataPacketWrite, capacity),
	}
	writer.writable = sync.NewCond(&writer.access)
	return writer
}

func (w *dataPacketWriter) start() {
	w.done = make(chan struct{})
	go w.run()
}

func (w *dataPacketWriter) write(session clientSession, packets []*buf.Buffer) error {
	request := &dataPacketWrite{session: session, result: make(chan error, 1)}
	packets = slices.Clone(packets)
	for len(packets) > 0 {
		w.access.Lock()
		for w.available == 0 && !w.closed {
			w.writable.Wait()
		}
		if w.closed {
			w.access.Unlock()
			buf.ReleaseMulti(packets)
			return ErrClientClosed
		}
		count := min(w.available, len(packets))
		w.available -= count
		request.packets = packets[:count:count]
		w.queue <- request
		w.access.Unlock()

		packets = packets[count:]
		err := <-request.result
		if err != nil {
			buf.ReleaseMulti(packets)
			return err
		}
	}
	return nil
}

func (w *dataPacketWriter) run() {
	defer close(w.done)
	for request := range w.queue {
		w.access.Lock()
		closed := w.closed
		w.access.Unlock()
		var err error
		if closed {
			buf.ReleaseMulti(request.packets)
			err = ErrClientClosed
		} else {
			err = request.session.WriteDataPacketBuffers(request.packets)
		}
		w.access.Lock()
		w.available += len(request.packets)
		w.writable.Broadcast()
		w.access.Unlock()
		request.result <- err
	}
}

func (w *dataPacketWriter) stop() {
	w.access.Lock()
	if !w.closed {
		w.closed = true
		close(w.queue)
		w.writable.Broadcast()
	}
	w.access.Unlock()
}

func (w *dataPacketWriter) wait() {
	if w.done != nil {
		<-w.done
	}
}
