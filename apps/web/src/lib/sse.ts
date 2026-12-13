"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import { apiUrl } from "./api";
import type { ScanEvent } from "./types";

export type StreamState = "connecting" | "open" | "reconnecting" | "closed" | "error";

const MAX_RETRIES = 6;

/**
 * Resilient EventSource for `GET /api/v1/scans/:id/stream`.
 *
 * * Sends cookies (`withCredentials`) so tenant scans authorize.
 * * Remembers the last stream entry id; transient drops are resumed by the
 *   browser with `Last-Event-ID`, hard failures by reopening with `?after=`.
 * * Closes itself on `scan_completed` / `scan_failed`.
 * * `resume()` reopens after the terminal event, e.g. after a re-verify.
 */
export function useScanStream(scanId: string, onEvent: (ev: ScanEvent) => void) {
  const [state, setState] = useState<StreamState>("connecting");
  const lastId = useRef<string | null>(null);
  const source = useRef<EventSource | null>(null);
  const retries = useRef(0);
  const timer = useRef<ReturnType<typeof setTimeout> | null>(null);
  const handler = useRef(onEvent);
  handler.current = onEvent;

  const close = useCallback(() => {
    if (timer.current) clearTimeout(timer.current);
    timer.current = null;
    source.current?.close();
    source.current = null;
  }, []);

  const open = useCallback(() => {
    close();
    const after = lastId.current ? `?after=${encodeURIComponent(lastId.current)}` : "";
    const es = new EventSource(apiUrl(`/api/v1/scans/${scanId}/stream${after}`), { withCredentials: true });
    source.current = es;
    setState(retries.current > 0 ? "reconnecting" : "connecting");

    es.onopen = () => {
      retries.current = 0;
      setState("open");
    };
    es.onmessage = (msg: MessageEvent<string>) => {
      if (msg.lastEventId) lastId.current = msg.lastEventId;
      let ev: ScanEvent;
      try {
        ev = JSON.parse(msg.data) as ScanEvent;
      } catch {
        return;
      }
      handler.current(ev);
      if (ev.type === "scan_completed" || ev.type === "scan_failed") {
        close();
        setState("closed");
      }
    };
    es.onerror = () => {
      // CONNECTING: the browser is already retrying with Last-Event-ID.
      if (es.readyState === EventSource.CONNECTING) {
        setState("reconnecting");
        return;
      }
      close();
      if (retries.current >= MAX_RETRIES) {
        setState("error");
        return;
      }
      const delay = Math.min(15_000, 500 * 2 ** retries.current);
      retries.current += 1;
      setState("reconnecting");
      timer.current = setTimeout(open, delay);
    };
  }, [scanId, close]);

  useEffect(() => {
    if (!scanId) return;
    open();
    return close;
  }, [open, close]);

  const resume = useCallback(() => {
    if (!scanId) return;
    retries.current = 0;
    open();
  }, [open, scanId]);

  return { state, resume };
}
