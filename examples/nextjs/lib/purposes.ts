// What a sealed message and a receipt are for. The browser and the server use
// the same bytes: a message sealed for this form does not open anywhere else,
// and a signature made as a receipt does not verify as anything else.
const encoder = new TextEncoder();

export const PURPOSE = encoder.encode("example/contact-form/v1");
export const RECEIPT = encoder.encode("example/receipt/v1");
