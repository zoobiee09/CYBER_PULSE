/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: {
        ink: "#070B14",        // page background: night navy
        panel: "#0D1322",
        raised: "#141C30",
        line: "#1F2A44",
        fg: "#EAF2FF",
        muted: "#94A3C4",
        faint: "#5F6E8F",
        vital: "#2BFFA3",      // neon green: healthy rhythm
        alarm: "#FF2E63",      // neon red-pink: attack
        warn: "#FFC53D",       // neon amber: warning
        net: "#22E4FF",        // neon cyan: network data
        agent: "#B46BFF",      // neon violet: AI agents
      },
      fontFamily: {
        sans: ["Barlow", "system-ui", "sans-serif"],
        vital: ['"Barlow Condensed"', "Barlow", "sans-serif"],
        mono: ['"JetBrains Mono"', "ui-monospace", "monospace"],
      },
    },
  },
  plugins: [],
};
