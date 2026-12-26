/// <reference types="vite/client" />

interface ImportMetaEnv {
  /** The public key the page encrypts to (base64). */
  readonly VITE_VAULT_PUBLIC_KEY: string;
  /** The public key the page verifies receipts with (base64). */
  readonly VITE_RECEIPT_PUBLIC_KEY: string;
}
