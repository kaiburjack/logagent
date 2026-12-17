let count = 0;

export async function GET() {
  count += 1;
  console.log(`handled hello ${count} for customer cust-${count % 7}`);
  if (count % 5 === 0) {
    console.warn(`inventory low for sku SKU-${count % 3} (${count % 4} left)`);
  }
  return Response.json({ ok: true, count });
}
