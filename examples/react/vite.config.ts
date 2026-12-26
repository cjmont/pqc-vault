import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

export default defineConfig({
  plugins: [react()],
  server: {
    // In development the page comes from Vite and the API from server.mjs.
    proxy: { "/api": "http://127.0.0.1:8787" },
  },
});
