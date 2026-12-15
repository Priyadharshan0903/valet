import { defineConfig, loadEnv, type Plugin } from "vite";
import react from "@vitejs/plugin-react";

// PLAN.md D6: strict CSP via <meta>, no inline scripts, connect-src limited to
// the Valet API. Injected at build time only, because the Vite dev server
// needs inline scripts for hot reload.
function cspPlugin(apiUrl: string): Plugin {
  return {
    name: "valet-csp",
    transformIndexHtml: {
      order: "post",
      handler(_html, ctx) {
        if (!ctx.bundle) return [];
        const connect = apiUrl ? `'self' ${new URL(apiUrl).origin}` : "'self'";
        const csp = [
          "default-src 'none'",
          "script-src 'self'",
          "style-src 'self'",
          "img-src 'self' data:",
          "font-src 'self'",
          `connect-src ${connect}`,
          "base-uri 'none'",
          "form-action 'none'",
        ].join("; ");
        return [
          {
            tag: "meta",
            attrs: { "http-equiv": "Content-Security-Policy", content: csp },
            injectTo: "head-prepend",
          },
        ];
      },
    },
  };
}

export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, ".", "VITE_");
  return {
    // Relative base works on a custom domain and on a github.io project path.
    base: "./",
    plugins: [react(), cspPlugin(env.VITE_API_URL ?? "")],
    build: { sourcemap: false, target: "es2022" },
  };
});
