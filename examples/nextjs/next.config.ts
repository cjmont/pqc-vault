import type { NextConfig } from "next";

const config: NextConfig = {
  // "pqc-vault" loads a native addon. It is required from node_modules at run
  // time instead of being copied into the server bundle.
  serverExternalPackages: ["pqc-vault"],
};

export default config;
