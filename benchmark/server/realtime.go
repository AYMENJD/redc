package main

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/coder/websocket"
)

func echoWebSocket(w http.ResponseWriter, r *http.Request) {
	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		CompressionMode: websocket.CompressionDisabled,
	})
	if err != nil {
		return
	}
	defer conn.CloseNow()
	conn.SetReadLimit(64)

	for {
		kind, data, err := conn.Read(r.Context())
		if err != nil {
			return
		}
		if kind != websocket.MessageBinary || len(data) != 64 {
			conn.Close(websocket.StatusUnsupportedData, "expected 64 binary bytes")
			return
		}
		if err := conn.Write(r.Context(), kind, data); err != nil {
			return
		}
	}
}

var eventData = strings.Repeat("x", 64)

func sendEvents(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()
	start, startErr := strconv.ParseInt(query.Get("start"), 10, 64)
	count, countErr := strconv.Atoi(query.Get("count"))
	first := time.Unix(0, start)
	delay := time.Until(first)
	if startErr != nil || countErr != nil || count < 1 || delay <= 0 {
		http.Error(w, "expected a future start and a positive event count", http.StatusBadRequest)
		return
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-store")
	flusher := http.NewResponseController(w)
	if err := flusher.Flush(); err != nil {
		return
	}

	const interval = 20 * time.Millisecond
	next := first
	timer := time.NewTimer(time.Until(next))
	defer timer.Stop()

	for index := 0; index < count; index++ {
		select {
		case <-r.Context().Done():
			return
		case <-timer.C:
		}

		_, err := fmt.Fprintf(w, "id: %d\ndata: %d\ndata: %s\n\n", index+1, time.Now().UnixNano(), eventData)
		if err != nil || flusher.Flush() != nil {
			return
		}
		next = next.Add(interval)
		timer.Reset(time.Until(next))
	}
}
