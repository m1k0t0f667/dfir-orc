import { expect, test } from "@playwright/test";
import { mockApi } from "./mock";

test("le responsable ajoute un membre et change son rôle", async ({ page }) => {
  const api = await mockApi(page);
  await page.goto("/cases/1");
  await page.getByRole("button", { name: "Actions du dossier" }).click();
  await page.getByRole("menuitem", { name: "Membres…" }).click();
  const dialog = page.getByRole("dialog", { name: "Membres du dossier" });
  await expect(dialog.getByRole("row")).toHaveCount(2);
  await dialog.getByLabel("Ajouter un compte").selectOption({ index: 1 });
  await dialog.getByRole("button", { name: "Ajouter", exact: true }).click();
  await expect(dialog.getByRole("row")).toHaveCount(3);
  const added = api.sent.at(-1)!;
  expect(added).toMatchObject({ method: "POST", path: "/cases/1/members", body: { role: "viewer" } });
  await dialog.getByRole("combobox", { name: /^Rôle de / }).selectOption("analyst");
  await expect.poll(() => api.sent.at(-1)).toMatchObject({ method: "PATCH", path: `/cases/1/members/${added.body.user_id}`, body: { role: "analyst" } });
});

test("un lecteur voit les membres sans pouvoir les changer", async ({ page }) => {
  await mockApi(page, "viewer");
  await page.goto("/cases/1");
  await page.getByRole("button", { name: "Actions du dossier" }).click();
  await page.getByRole("menuitem", { name: "Membres…" }).click();
  const dialog = page.getByRole("dialog", { name: "Membres du dossier" });
  await expect(dialog.getByRole("row")).toHaveCount(2);
  await expect(dialog.getByLabel("Ajouter un compte")).toHaveCount(0);
  await expect(dialog.getByRole("button", { name: "Quitter" })).toBeVisible();
});

test("un administrateur rejoint un dossier dont il n'est pas membre", async ({ page }) => {
  const api = await mockApi(page);
  Object.assign(api.cases[3], { member: false, permissions: [] });
  await page.goto("/cases");
  // Not one of mine: shown on request only, without its figures.
  const row = page.getByRole("listitem").filter({ hasText: "Hameçonnage" });
  await expect(page.getByRole("listitem")).toHaveCount(3);
  await page.getByRole("button", { name: /^Tous/ }).click();
  await expect(page).toHaveURL(/all=1/);
  await expect(row.getByRole("link")).toHaveCount(0);
  await expect(row).toHaveText("INC-2026-049Hameçonnage ciblé, direction financièreRejoindre");
  await row.getByRole("button", { name: "Rejoindre" }).click();
  const dialog = page.getByRole("dialog", { name: "Rejoindre le dossier" });
  await expect(dialog).toContainText("Les membres le verront dans le journal du dossier.");
  expect(api.sent).toEqual([]);
  await dialog.getByRole("button", { name: "Rejoindre comme responsable" }).click();
  await expect(page).toHaveURL(/\/cases\/4$/);
  expect(api.sent.at(-1)).toMatchObject({ method: "POST", path: "/cases/4/join" });
});
