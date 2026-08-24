// Every call throws, so Next's own logger prints its error line and the
// stack -- the shape the agent has to cope with, however it looks.
export async function GET() {
  throw new Error("reservation failed for the current order");
}
