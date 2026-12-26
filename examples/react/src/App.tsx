import { SecureForm } from "./SecureForm.tsx";

export function App() {
  return (
    <main>
      <h1>pqc-vault in React</h1>
      <p>
        What you type is encrypted in this page with the server's public key (X25519 + ML-KEM-768). Only the
        server holds the key that opens it.
      </p>
      <SecureForm />
    </main>
  );
}
