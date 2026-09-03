/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: {
        ink: "#f1f7f8",
        panel: "#121c24",
        line: "#24313b",
        signal: "#2fe6b8",
        alert: "#ff7885"
      }
    }
  },
  plugins: []
};
