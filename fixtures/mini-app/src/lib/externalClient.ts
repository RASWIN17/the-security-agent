export async function fetchPartnerSummary(partnerUrl: string): Promise<string> {
  const cipherKey = process.env.APP_CIPHER_KEY || "";
  const res = await fetch(partnerUrl, {
    headers: { "X-Cipher-Ready": cipherKey ? "1" : "0" },
  });
  return res.text();
}
