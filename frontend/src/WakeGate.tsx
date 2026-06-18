import { useEffect, useState } from "react";
import api from "./api";

/**
 * Gates the app on a quick /api/health check.
 *
 * On a warm server this resolves in well under a second and the splash barely
 * shows. On the free Render tier the instance sleeps after idle; a returning
 * visitor (whose browser already cached the JS) hits a cold server, so this
 * splash stays up — with an explanation — until the server wakes (~30–60s).
 */
export default function WakeGate({ children }: { children: JSX.Element }) {
  const [ready, setReady] = useState(false);
  const [slow, setSlow] = useState(false);

  useEffect(() => {
    let cancelled = false;
    // Only reveal the "waking up" explanation if the check is actually slow,
    // so a normal fast load doesn't flash scary text.
    const slowTimer = setTimeout(() => !cancelled && setSlow(true), 2500);

    const ping = async () => {
      try {
        await api.get("/health", { timeout: 8000 });
        if (!cancelled) setReady(true);
      } catch {
        if (!cancelled) setTimeout(ping, 2000); // keep retrying while it wakes
      }
    };
    ping();

    return () => {
      cancelled = true;
      clearTimeout(slowTimer);
    };
  }, []);

  if (ready) return children;

  return (
    <div className="min-h-screen flex flex-col items-center justify-center gap-5 text-center px-6">
      <div className="text-5xl">🛡️</div>
      <div className="text-xl font-bold">ThreatLens</div>
      <div className="w-9 h-9 rounded-full border-[3px] border-edge border-t-blue-500 animate-spin" />
      <div className="text-sm text-slate-400 max-w-sm leading-relaxed">
        {slow ? (
          <>
            Waking up the demo server…
            <br />
            <span className="text-slate-500">
              This live demo runs on a free instance that sleeps when idle. The first
              visit can take up to a minute while it starts up and loads sample threat
              data. Thanks for your patience.
            </span>
          </>
        ) : (
          "Connecting to the platform…"
        )}
      </div>
    </div>
  );
}
