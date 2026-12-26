import { HttpErrorResponse } from "@angular/common/http";
import { Component, inject, signal } from "@angular/core";

import { Vault } from "./vault";

type State =
  | { status: "idle" }
  | { status: "sending" }
  | { status: "delivered"; bytes: number }
  | { status: "failed"; reason: string };

@Component({
  selector: "app-root",
  template: `
    <main>
      <h1>pqc-vault in Angular</h1>
      <p>
        What you type is encrypted in this page with the server's public key (X25519 + ML-KEM-768). Only the
        server holds the key that opens it.
      </p>
      <form (submit)="send($event, message.value)">
        <label for="message">Message</label>
        <textarea id="message" #message required rows="4"></textarea>
        <button type="submit" [disabled]="state().status === 'sending'">
          {{ state().status === "sending" ? "Encrypting and sending" : "Send encrypted" }}
        </button>
        @let current = state();
        @if (current.status === "delivered") {
          <p role="status">Delivered: {{ current.bytes }} encrypted bytes, receipt verified.</p>
        }
        @if (current.status === "failed") {
          <p role="alert">Not delivered: {{ current.reason }}</p>
        }
      </form>
    </main>
  `,
})
export class App {
  private readonly vault = inject(Vault);

  protected readonly state = signal<State>({ status: "idle" });

  // The handler of the submit event: the encryption is caused by the user
  // pressing the button. Setting the signal is what tells Angular to render.
  protected async send(event: Event, message: string): Promise<void> {
    event.preventDefault();
    this.state.set({ status: "sending" });
    try {
      this.state.set({ status: "delivered", bytes: await this.vault.send(message) });
    } catch (error) {
      this.state.set({ status: "failed", reason: reasonOf(error) });
    }
  }
}

function reasonOf(error: unknown): string {
  if (error instanceof HttpErrorResponse) return `the server answered ${error.status}`;
  // The message of a PqcVaultError is generic and safe to show.
  return error instanceof Error ? error.message : "unexpected error";
}
