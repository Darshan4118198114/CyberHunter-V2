/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: {
        ink: "#e2e8f0",
        muted: "#8b9bb4",
        panel: "#141a24",
        surface: "#0e131b",
        "surface-alt": "#18202c",
        line: "#232e3f",
        signal: "#06b6d4",
        accent: "#3b82f6",
        alert: "#ef4444"
      }
    }
  },
  plugins: []
};
