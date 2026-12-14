/** @type {import('tailwindcss').Config} */
export default {
  darkMode: ["class"],
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: {
        soc: {
          bg: "#070b14",
          surface: "#0d1424",
          panel: "#111a2e",
          border: "#1e293b",
          accent: "#38bdf8",
          accentMuted: "#0284c7",
          critical: "#ef4444",
          high: "#f97316",
          medium: "#eab308",
          low: "#3b82f6",
          ok: "#10b981",
        },
      },
    },
  },
  plugins: [],
};
