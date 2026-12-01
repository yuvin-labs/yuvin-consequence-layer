import { useCallback, useEffect, useRef, useState } from "react";
import type { Envelope } from "../api/client";
import { ConsoleApiError } from "../api/client";

const POLLING_KEY = "yuvin.polling";

export function pollInterval(defaultMs: number): number {
  try {
    return localStorage.getItem(POLLING_KEY) === "off" ? 0 : defaultMs;
  } catch {
    return defaultMs;
  }
}

export function usePoll<T>(
  fetcher: () => Promise<Envelope<T>>,
  intervalMs: number,
  options: { enabled?: boolean } = {},
) {
  const enabled = options.enabled ?? true;
  const [data, setData] = useState<T | null>(null);
  const [asOf, setAsOf] = useState("");
  const [error, setError] = useState<ConsoleApiError | null>(null);
  const fetcherRef = useRef(fetcher);
  fetcherRef.current = fetcher;

  const refresh = useCallback(() => {
    if (!enabled) return;
    fetcherRef
      .current()
      .then((env) => {
        setData(env.data);
        setAsOf(new Date().toLocaleTimeString());
        setError(null);
      })
      .catch((e) => setError(e as ConsoleApiError));
  }, [enabled]);

  useEffect(() => {
    if (!enabled) return;
    refresh();
    if (intervalMs <= 0) return;
    const id = window.setInterval(refresh, intervalMs);
    return () => window.clearInterval(id);
  }, [enabled, refresh, intervalMs]);

  return { data, asOf, error, refresh };
}
