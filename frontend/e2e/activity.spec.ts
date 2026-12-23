import { expect, Page, test } from "@playwright/test";
import { Mock, mockApi } from "./mock";

const panel = (p: Page) => p.getByRole("dialog", { name: "Activité" });
const jobs = (p: Page, group: string) => panel(p).getByRole("region", { name: group }).getByRole("link");

let api: Mock;
test.beforeEach(async ({ page }) => {
  api = await mockApi(page);
});

test("Activité dit ce qui attend, ce qui tourne et ce qui vient de finir", async ({ page }) => {
  await page.goto("/cases/1?tab=findings");
  const button = page.getByRole("button", { name: "Activité : 1 élément vous attend" });
  await button.click();
  await expect(panel(page)).toBeFocused();
  await expect(panel(page).getByRole("heading", { level: 2 })).toHaveText(["Vous attend", "En cours", "Terminé"]);
  await expect(jobs(page, "Vous attend")).toHaveText(["Archive protégée7 minSRV-DC01, INC-2026-058Mot de passe requis. GetThis_Protected.7z a été mise de côté à l'extraction."]);
  // What runs says since when; what waits its turn says so. A collection without a machine goes by its name.
  await expect(jobs(page, "En cours")).toHaveText(["Analyse Hayabusa2 minPC-DIR-03, INC-2026-061", "Extraction de collecteen attenteMAIL-01, INC-2026-061"]);
  await expect(jobs(page, "Terminé")).toHaveText(["Mise à jour des sourcesÉchecil y a 8 minsigmadépôt injoignable", "Analyse YARAil y a 12 minSRV-FIC02, INC-2026-058"]);

  // Keys of the screen below are not heard meanwhile.
  await page.keyboard.press("v");
  expect(api.sent).toEqual([]);
  await page.keyboard.press("Escape");
  await expect(panel(page)).toBeHidden();
  await expect(button).toBeFocused();

  await button.click();
  await page.getByRole("region", { name: "Détail de la détection" }).click({ position: { x: 200, y: 400 } });
  await expect(panel(page)).toBeHidden();

  // What waits leads to where the password is asked for.
  await button.click();
  await jobs(page, "Vous attend").click();
  await expect(page).toHaveURL(/\/collections\/13$/);
  await expect(panel(page)).toBeHidden();
  await button.click();
  await panel(page).getByRole("link", { name: "Toutes les tâches" }).click();
  await expect(page).toHaveURL(/\/jobs$/);
});

test("le bouton suit ce qui se passe, sans recharger la page", async ({ page }) => {
  api.activity = { waiting: [], running: [], done: [] };
  await page.goto("/cases/1");
  const button = page.getByRole("button", { name: /^Activité/ });
  await expect(button).toHaveAccessibleName("Activité");
  await button.click();
  await expect(panel(page)).toContainText("Rien en cours.");
  // An analysis starts: the open panel shows it within a few seconds.
  api.activity.running.push({ kind: "analysis.run", status: "running", job_id: 7, case_id: 1, case_name: "INC-2026-058 — Rançongiciel", collection_id: 11, hostname: "SRV-IIS01", engine: "yara", created_at: new Date().toISOString(), started_at: new Date().toISOString() });
  await expect(jobs(page, "En cours")).toHaveText([/^Analyse YARA\d+ sSRV-IIS01, INC-2026-058$/]);
  await page.keyboard.press("Escape");
  await expect(button).toHaveAccessibleName("Activité : 1 tâche en cours");
  api.activity.running.length = 0;
  api.activity.waiting.push({ kind: "collection.protected", status: "waiting", case_id: 1, case_name: "Sans référence", collection_id: 11, collection: "c1", archives: ["a.7z", "b.7z"], created_at: new Date().toISOString() });
  await expect(button).toHaveAccessibleName("Activité : 1 élément vous attend", { timeout: 8000 });
  await button.click();
  await expect(jobs(page, "Vous attend")).toContainText("c1, Sans référence");
  await expect(jobs(page, "Vous attend")).toContainText("a.7z, b.7z ont été mises de côté");
});

test("une erreur de lecture est dite dans le panneau", async ({ page }) => {
  api.fail = (u) => u.pathname === "/api/activity";
  await page.goto("/cases");
  await page.getByRole("button", { name: /^Activité/ }).click();
  await expect(panel(page)).toContainText("L'activité n'a pas pu être lue : base de données indisponible");
});

test("une suppression se suit dans Activité, et celle qui s'est arrêtée attend", async ({ page }) => {
  const api = await mockApi(page);
  api.activity.waiting.push({ kind: "deletion.collection", status: "failed", deletion_id: 9, target_id: 42, error: "disque plein", created_at: new Date(Date.now() - 600000).toISOString() });
  api.activity.running.push({ kind: "deletion.case", status: "running", deletion_id: 7, target_id: 4, created_at: new Date(Date.now() - 60000).toISOString() });
  await page.goto("/cases");
  await page.getByRole("button", { name: /^Activité/ }).click();
  const panel = page.getByRole("dialog", { name: "Activité" });
  const stopped = panel.getByRole("region", { name: "Vous attend" }).getByRole("link", { name: /Suppression d'une collecte/ });
  await expect(stopped).toContainText("Incomplète");
  await expect(stopped).toContainText("n° 42");
  await expect(stopped).toContainText("disque plein");
  await panel.getByRole("region", { name: "En cours" }).getByRole("link", { name: /Suppression d'un dossier/ }).click();
  await expect(page).toHaveURL(/\/cases\/4\/delete\?deletion=7$/);
});
