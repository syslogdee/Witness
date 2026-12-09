export default {
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: {
        bg: "#0f1116",
        panel: "#171a21",
        panel2: "#1e222b",
        edge: "#2a2f3a",
        ink: "#e6e9ef",
        dim: "#9aa4b2",
        accent: "#3b82f6",
        danger: "#ef4444",
        warn: "#f59e0b",
        ok: "#22c55e",
      },
      fontFamily: {
        mono: ["ui-monospace", "SFMono-Regular", "Menlo", "Consolas", "monospace"],
      },
    },
  },
  plugins: [],
};
