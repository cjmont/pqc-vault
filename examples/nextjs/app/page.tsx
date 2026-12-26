import { SecureForm } from "./secure-form";

export default function Page() {
  return (
    <main>
      <h1>pqc-vault in Next.js</h1>
      <p>
        What you type is encrypted in this page with the server's public key (X25519 + ML-KEM-768). Only the
        server holds the key that opens it.
      </p>
      <SecureForm />
    </main>
  );
}
