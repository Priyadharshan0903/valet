import { createContext, useCallback, useContext, useMemo, useState, type ReactNode } from "react";
import s from "./Toast.module.css";

type Tone = "ok" | "bad";
type Push = (message: string, tone?: Tone) => void;

const Ctx = createContext<Push>(() => {});
export const useToast = () => useContext(Ctx);

export function ToastProvider({ children }: { children: ReactNode }) {
  const [items, setItems] = useState<Array<{ id: number; message: string; tone: Tone }>>([]);

  const push = useCallback<Push>((message, tone = "ok") => {
    const id = Date.now() + Math.random();
    setItems((x) => [...x, { id, message, tone }]);
    setTimeout(() => setItems((x) => x.filter((i) => i.id !== id)), 4000);
  }, []);

  const value = useMemo(() => push, [push]);

  return (
    <Ctx.Provider value={value}>
      {children}
      <div className={s.stack} role="status" aria-live="polite">
        {items.map((i) => (
          <div key={i.id} className={`${s.toast} ${i.tone === "bad" ? s.bad : ""}`}>
            {i.message}
          </div>
        ))}
      </div>
    </Ctx.Provider>
  );
}
