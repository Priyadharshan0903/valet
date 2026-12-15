import { useCallback, useEffect, useRef, useState } from "react";

interface Page<T> {
  items: T[];
  next_cursor: string | null;
  total: number;
}

export interface InfiniteState<T> {
  items: T[];
  total: number;
  /** first page for the current filters is loading */
  loading: boolean;
  /** a follow-up page is loading */
  loadingMore: boolean;
  hasMore: boolean;
  error: string | undefined;
  loadMore: () => void;
  retry: () => void;
}

/**
 * Cursor-paged list. Resets and refetches the first page whenever `deps`
 * change. Responses from superseded requests are discarded, so quick filter
 * changes can never show stale rows.
 */
export function useInfinite<T>(fetchPage: (cursor?: string) => Promise<Page<T>>, deps: unknown[]): InfiniteState<T> {
  const [items, setItems] = useState<T[]>([]);
  const [total, setTotal] = useState(0);
  const [cursor, setCursor] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [loadingMore, setLoadingMore] = useState(false);
  const [error, setError] = useState<string>();
  const [tick, setTick] = useState(0);
  const gen = useRef(0);
  const busy = useRef(false);
  const fetchRef = useRef(fetchPage);
  fetchRef.current = fetchPage;

  useEffect(() => {
    const mine = ++gen.current;
    busy.current = true;
    setLoading(true);
    setError(undefined);
    fetchRef.current().then(
      (p) => {
        if (mine !== gen.current) return;
        setItems(p.items);
        setTotal(p.total);
        setCursor(p.next_cursor);
        setLoading(false);
        busy.current = false;
      },
      (e: unknown) => {
        if (mine !== gen.current) return;
        setError(e instanceof Error ? e.message : String(e));
        setLoading(false);
        busy.current = false;
      },
    );
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [tick, ...deps]);

  const loadMore = useCallback(() => {
    if (busy.current || cursor === null) return;
    const mine = gen.current;
    busy.current = true;
    setLoadingMore(true);
    fetchRef.current(cursor).then(
      (p) => {
        if (mine !== gen.current) return;
        setItems((prev) => prev.concat(p.items));
        setCursor(p.next_cursor);
        setLoadingMore(false);
        busy.current = false;
      },
      (e: unknown) => {
        if (mine !== gen.current) return;
        setError(e instanceof Error ? e.message : String(e));
        setLoadingMore(false);
        busy.current = false;
      },
    );
  }, [cursor]);

  const retry = useCallback(() => {
    setError(undefined);
    busy.current = false;
    if (items.length === 0) setTick((t) => t + 1);
    else loadMore();
  }, [items.length, loadMore]);

  return { items, total, loading, loadingMore, hasMore: cursor !== null, error, loadMore, retry };
}

/** Calls `onVisible` whenever the returned sentinel node nears the viewport. */
export function useSentinel(onVisible: () => void, enabled: boolean) {
  const cb = useRef(onVisible);
  cb.current = onVisible;
  const [node, setNode] = useState<HTMLElement | null>(null);
  useEffect(() => {
    if (!node || !enabled) return;
    const io = new IntersectionObserver((entries) => entries.some((e) => e.isIntersecting) && cb.current(), {
      rootMargin: "400px 0px",
    });
    io.observe(node);
    return () => io.disconnect();
  }, [node, enabled]);
  return setNode;
}
