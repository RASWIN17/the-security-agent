"use client";

export async function loadCatalogPreview(): Promise<unknown> {
  const res = await fetch("/api/catalog/public");
  return res.json();
}
