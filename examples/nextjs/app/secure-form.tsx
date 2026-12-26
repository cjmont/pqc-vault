"use client";

import { useActionState } from "react";

import { isReceiptFor, sealForServer } from "@/lib/vault-client";

type State =
  | { status: "idle" }
  | { status: "delivered"; bytes: number }
  | { status: "failed"; reason: string };

// A form action: React calls it on submit, with the fields of the form. The
// encryption is caused by the user pressing the button, so it belongs here and
// not in an Effect. It runs in the browser: the text is sealed before it
// leaves the page.
async function send(_previous: State, form: FormData): Promise<State> {
  const message = String(form.get("message") ?? "");
  try {
    const sealed = await sealForServer(message);
    const response = await fetch("/api/messages", {
      method: "POST",
      headers: { "Content-Type": "application/octet-stream" },
      body: sealed,
    });
    if (!response.ok) return { status: "failed", reason: `the server answered ${response.status}` };

    // The answer is a signature over what was sent. Checking it against the
    // key in the bundle tells this page that the holder of the signing key
    // received these exact bytes, whatever relayed them.
    const receipt = new Uint8Array(await response.arrayBuffer());
    if (!(await isReceiptFor(sealed, receipt))) {
      return { status: "failed", reason: "the receipt is not valid" };
    }
    return { status: "delivered", bytes: sealed.length };
  } catch (error) {
    // The message of a PqcVaultError is generic and safe to show.
    return { status: "failed", reason: error instanceof Error ? error.message : "unexpected error" };
  }
}

export function SecureForm() {
  const [state, action, pending] = useActionState(send, { status: "idle" });

  return (
    <form action={action}>
      <label htmlFor="message">Message</label>
      <textarea id="message" name="message" required rows={4} />
      <button type="submit" disabled={pending}>
        {pending ? "Encrypting and sending" : "Send encrypted"}
      </button>
      {state.status === "delivered" && (
        <p role="status">Delivered: {state.bytes} encrypted bytes, receipt verified.</p>
      )}
      {state.status === "failed" && <p role="alert">Not delivered: {state.reason}</p>}
    </form>
  );
}
