import { expect, Page, test } from "@playwright/test";
import { Mock, mockApi } from "./mock";

const rows = (p: Page) => p.getByRole("listitem");
const row = (p: Page, name: string) => rows(p).filter({ hasText: name });

let api: Mock;
test.beforeEach(async ({ page }) => {
  api = await mockApi(page);
});

test("un dossier par ligne, ouverts puis clos, avec ce qui reste à traiter", async ({ page }) => {
  await page.goto("/cases");
  await expect(rows(page)).toHaveCount(4);
  await expect(page.getByRole("heading", { level: 2 })).toHaveText(["Ouverts3", "Clos1"]);
  const morvan = row(page, "Ateliers Morvan").getByRole("link");
  // Reference, name, critical and high rules, rules to triage, machines, members, last activity.
  await expect(morvan.locator("> span")).toHaveText(["INC-2026-058", "Rançongiciel, Ateliers Morvan", "44", "16", "5", "CMLNSO", "il y a 12 min"]);
  await expect(morvan.getByTitle("4 règles critiques avec une détection ouverte")).toBeVisible();
  await expect(morvan.getByRole("img", { name: "Membres : c.martel, l.nguyen, s.okafor" })).toBeVisible();
  // No reference in the name, nothing to triage: said without a figure that would draw the eye.
  await expect(row(page, "Poste nomade").locator("a > span")).toHaveText(["—", /^Poste nomade perdu/, "", "0", "1", "CM", "il y a 4 j"]);
  // More than three members: two, and how many more.
  await expect(row(page, "Hameçonnage").locator(".avatars")).toHaveText("CMLN+3");
  for (const r of await rows(page).all()) expect((await r.boundingBox())!.height).toBe(38);
  // The panel scrolls, the page never does.
  expect(await page.evaluate(() => document.documentElement.scrollHeight - innerHeight)).toBeLessThanOrEqual(0);
  await morvan.click();
  await expect(page).toHaveURL(/\/cases\/1$/);
});

test("la recherche est dans l'adresse, J et K parcourent, Entrée ouvre", async ({ page }) => {
  await page.goto("/cases");
  await expect(rows(page)).toHaveCount(4);
  await page.keyboard.press("/");
  const search = page.getByRole("searchbox", { name: "Rechercher un dossier" }).or(page.getByLabel("Rechercher un dossier"));
  await expect(search).toBeFocused();
  await page.keyboard.type("HAMECON");
  await expect(rows(page)).toHaveCount(1);
  await expect(page).toHaveURL(/q=HAMECON/);
  await expect(page.getByRole("heading", { level: 2 })).toHaveText(["Clos1"]);
  // By a member too.
  await search.fill("okafor");
  await expect(rows(page)).toHaveText([/Rançongiciel/, /Hameçonnage/]);
  await search.fill("rien de tel");
  await expect(page.getByRole("heading", { name: "Aucun dossier ne contient « rien de tel »" })).toBeVisible();
  await page.getByRole("button", { name: "Effacer la recherche" }).last().click();
  await expect(rows(page)).toHaveCount(4);

  await page.keyboard.press("j");
  await expect(row(page, "Rançongiciel").getByRole("link")).toBeFocused();
  await page.keyboard.press("j");
  await page.keyboard.press("j");
  await page.keyboard.press("k");
  await expect(row(page, "Messagerie").getByRole("link")).toBeFocused();
  await page.keyboard.press("Enter");
  await expect(page).toHaveURL(/\/cases\/2$/);
  // A link with a search opens the same list.
  await page.goto("/cases?q=morvan");
  await expect(rows(page)).toHaveCount(1);
});

test("C crée un dossier ; un lecteur n'en crée pas", async ({ page }) => {
  await page.goto("/cases");
  await expect(rows(page)).toHaveCount(4);
  await page.keyboard.press("c");
  const dialog = page.getByRole("dialog", { name: "Nouveau dossier" });
  await expect(dialog.getByLabel("Nom")).toBeFocused();
  // Typed in the dialog, C is a letter.
  await page.keyboard.type("cc");
  await expect(dialog.getByLabel("Nom")).toHaveValue("cc");
  await page.keyboard.press("Escape");
  await expect(dialog).toBeHidden();

  await mockApi(page, "viewer");
  await page.reload();
  await expect(rows(page)).toHaveCount(4);
  await expect(page.getByRole("button", { name: /Nouveau dossier/ })).toHaveCount(0);
  await page.keyboard.press("c");
  await expect(dialog).toBeHidden();
  // Only the cases of the user: no choice between "mine" and "all".
  await expect(page.getByRole("group", { name: "Dossiers affichés" })).toHaveCount(0);
});

test("aucun dossier : dit quoi faire selon le rôle", async ({ page }) => {
  api.cases.length = 0;
  await page.goto("/cases");
  await expect(page.getByText("Créez un dossier pour regrouper les éléments d'un incident.")).toBeVisible();
  await mockApi(page, "viewer").then((m) => (m.cases.length = 0));
  await page.reload();
  await expect(page.getByText("Vous n'êtes membre d'aucun dossier.")).toBeVisible();
});

test.describe("écran étroit", () => {
  test.use({ viewport: { width: 700, height: 800 } });
  test("la liste garde le nom, ce qui reste à traiter et l'activité", async ({ page }) => {
    await page.goto("/cases");
    await expect(rows(page)).toHaveCount(4);
    const cells = row(page, "Ateliers Morvan").locator("a > span");
    await expect(cells.nth(1)).toBeVisible();
    await expect(cells.nth(3)).toBeVisible();
    await expect(cells.nth(6)).toBeVisible();
    await expect(cells.nth(5)).toBeHidden();
    const list = page.locator(".cases .scroll");
    expect(await list.evaluate((e) => e.scrollWidth - e.clientWidth)).toBeLessThanOrEqual(0);
  });
});
