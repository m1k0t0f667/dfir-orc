import { expect, test } from "@playwright/test";
import { mockApi } from "./mock";

test("le dossier courant reste dans la barre latérale et se change au clavier", async ({ page }) => {
  await mockApi(page);
  await page.goto("/cases/1");
  const side = page.getByRole("navigation", { name: "Navigation principale" });
  await side.getByRole("link", { name: "Collecteurs" }).click();
  await expect(page).toHaveURL(/\/collectors$/);
  const button = side.getByRole("button", { name: /Changer de dossier/ });
  await expect(button).toContainText("Rançongiciel, Ateliers Morvan");
  await button.focus();
  await page.keyboard.press("Enter");
  await expect(page.getByRole("menuitemradio", { name: /Rançongiciel/ })).toBeFocused();
  await page.keyboard.press("ArrowDown");
  await page.keyboard.press("Escape");
  await expect(button).toBeFocused();
  await page.keyboard.press("Enter");
  await page.keyboard.press("ArrowDown");
  await page.keyboard.press("Enter");
  await expect(page).toHaveURL(/\/cases\/2$/);
  await expect(button).toContainText("Messagerie compromise");
});

test("un lecteur ne voit ni tri ni actions d'écriture", async ({ page }) => {
  await mockApi(page, "viewer");
  await page.goto("/cases/1?tab=findings");
  await expect(page.getByRole("listbox").getByRole("option")).toHaveCount(16);
  await expect(page.getByRole("button", { name: /^Appliquer/ })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Actions de la règle" })).toHaveCount(0);
  await page.getByRole("button", { name: "Actions du dossier" }).click();
  await expect(page.getByRole("menuitem")).toHaveText(["Exporter les IOC…", "Rapport d'incident", "Rapport en Markdown", "Membres…"]);
});

test("un dialogue garde le focus puis le rend", async ({ page }) => {
  await mockApi(page);
  await page.goto("/cases");
  const button = page.getByRole("button", { name: "Nouveau dossier" });
  await button.click();
  await expect(page.getByLabel("Nom")).toBeFocused();
  for (let i = 0; i < 6; i++) await page.keyboard.press("Tab");
  expect(await page.evaluate(() => document.activeElement === document.body || !!document.activeElement?.closest("dialog"))).toBe(true);
  await page.keyboard.press("Escape");
  await expect(button).toBeFocused();
});

test.describe("téléphone", () => {
  test.use({ viewport: { width: 390, height: 844 } });
  test("la navigation et le détail s'ouvrent par-dessus la liste", async ({ page }) => {
    await mockApi(page);
    await page.goto("/cases/1?tab=findings");
    const side = page.getByRole("navigation", { name: "Navigation principale" });
    await expect(side).toBeHidden();
    await page.getByRole("listbox").getByRole("option").nth(2).click();
    const detail = page.getByRole("region", { name: "Détail de la détection" });
    await expect(detail).toContainText("LSASS");
    await page.getByRole("button", { name: "Revenir à la liste" }).click();
    await expect(detail).toBeHidden();
    await page.getByRole("button", { name: "Menu", exact: true }).click();
    await side.getByRole("link", { name: "Tous les dossiers" }).click();
    await expect(side).toBeHidden();
    await expect(page.getByRole("heading", { name: "Dossiers" })).toBeVisible();
    expect(await page.evaluate(() => document.documentElement.scrollWidth - innerWidth)).toBeLessThanOrEqual(0);
  });
});
