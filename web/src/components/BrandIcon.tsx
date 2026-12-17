// Real brand logos for the services a secret points at (simple-icons, CC0).
// Hosts without a logo get a neutral key glyph rather than an invented one.

import {
  siAnthropic, siAsana, siCloudflare, siDatadog, siGithub, siGmail, siGoogle, siHuggingface, siJira,
  siLinear, siNotion, siSentry, siStripe, siVercel,
  type SimpleIcon,
} from "simple-icons";
import s from "./BrandIcon.module.css";

type Brand = Pick<SimpleIcon, "path" | "hex">;

const BY_DOMAIN: Record<string, Brand> = {
  "github.com": siGithub,
  "githubusercontent.com": siGithub,
  "stripe.com": siStripe,
  "notion.com": siNotion,
  "notion.so": siNotion,
  "linear.app": siLinear,
  "googleapis.com": siGoogle,
  "google.com": siGoogle,
  "gmail.com": siGmail,
  "atlassian.net": siJira,
  "atlassian.com": siJira,
  "asana.com": siAsana,
  "cloudflare.com": siCloudflare,
  "datadoghq.com": siDatadog,
  "sentry.io": siSentry,
  "huggingface.co": siHuggingface,
  "vercel.com": siVercel,
  "anthropic.com": siAnthropic,
};

export function brandFor(host: string | undefined): Brand | null {
  if (!host) return null;
  const parts = host.toLowerCase().split(".");
  for (let i = 0; i < parts.length - 1; i++) {
    const hit = BY_DOMAIN[parts.slice(i).join(".")];
    if (hit) return hit;
  }
  return null;
}

// Near-black marks vanish on a dark theme, so they follow the text colour.
const isInk = (hex: string) => /^(0|1|2)[0-9a-f]{5}$/i.test(hex) && parseInt(hex.slice(0, 2), 16) < 0x30;

/**
 * Accent colour for a service: its brand colour, or the theme's text colour for
 * near-black marks, or the Valet accent when the host has no known brand.
 */
export function toneFor(host: string | undefined): string {
  const brand = brandFor(host);
  if (!brand) return "var(--brand)";
  return isInk(brand.hex) ? "var(--text)" : `#${brand.hex}`;
}

export function BrandIcon({ host, size = 20 }: { host: string | undefined; size?: number }) {
  const brand = brandFor(host);
  if (!brand) {
    return (
      <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.7"
        strokeLinecap="round" strokeLinejoin="round" className={s.fallback} aria-hidden>
        <path d="M10.5 13.5 20 4M16 8l3 3M7 21a4 4 0 1 1 0-8 4 4 0 0 1 0 8z" />
      </svg>
    );
  }
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" aria-hidden>
      <path d={brand.path} fill={isInk(brand.hex) ? "currentColor" : `#${brand.hex}`} />
    </svg>
  );
}

/** Logo in a bordered square, like an app tile. */
export function BrandTile({ host, size = 40 }: { host: string | undefined; size?: number }) {
  return (
    <span className={s.tile} style={{ width: size, height: size }}>
      <BrandIcon host={host} size={Math.round(size * 0.52)} />
    </span>
  );
}
