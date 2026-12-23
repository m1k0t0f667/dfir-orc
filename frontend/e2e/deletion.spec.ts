import { expect, Page, test } from "@playwright/test";
import { Deletion } from "../src/types";
import { mockApi } from "./mock";

const NAME = "INC-2026-058 — Rançongiciel, Ateliers Morvan";

const deletion = (d: Partial<Deletion>): Deletion => ({
  id: 7,
  kind: "case",
  target_id: 1,
  status: "done",
  step: "",
  error: "",
  requested_by: "c.martel",
  requested_at: "2026-12-15T10:00:00Z",
  finished_at: null,
  ...d,
});

/** Serves the deletions; the returned object is what the next request will see. */
async function deletions(page: Page, items: Deletion[], orphans: string[] = []) {
  const state = { items, orphans };
  await page.route(/\/api\/deletions(\?|$)/, (r) => r.fulfill({ json: state }));
  return state;
}

test("supprimer un dossier : l'inventaire, puis son nom exact", async ({ page }) => {
  const api = await mockApi(page);
  await page.goto("/cases/1");
  await page.getByRole("button", { name: "Actions du dossier" }).click();
  await page.getByRole("menuitem", { name: "Supprimer le dossier…" }).click();
  await expect(page).toHaveURL(/\/cases\/1\/delete$/);
  await expect(page.getByRole("heading", { name: "Supprimer définitivement ce dossier" })).toBeVisible();

  // What goes, with how much of it.
  const rows = page.getByRole("listitem");
  await expect(rows.filter({ hasText: "5 collectes : archives et fichiers extraits" })).toContainText("57 Go");
  await expect(rows.filter({ hasText: "Événements de la timeline" })).toContainText("3 600 889");
  await expect(rows.filter({ hasText: "Détections" })).toContainText("1 735, dont 212 triées");
  await expect(rows.filter({ hasText: "IOC propres au dossier" })).toContainText("12");
  await expect(page.getByText("Un traitement est en cours ou en attente sur ce dossier : il sera arrêté.")).toBeVisible();
  await expect(page.getByRole("link", { name: "Télécharger le rapport d'incident avant" })).toHaveAttribute("href", "/api/cases/1/report?format=md");

  const confirm = page.getByRole("button", { name: "Supprimer définitivement" });
  const name = page.getByRole("textbox", { name: /Pour confirmer/ });
  await expect(name).toBeFocused();
  await expect(confirm).toBeDisabled();
  await name.fill(NAME.slice(0, -1));
  await name.press("Enter");
  await expect(confirm).toBeDisabled();
  expect(api.sent).toEqual([]);
  await name.fill(NAME);
  await confirm.click();
  expect(api.sent).toEqual([{ method: "DELETE", path: "/cases/1", body: { name: NAME } }]);

  // The same page follows the deletion, and its address finds it again.
  await expect(page).toHaveURL(/\/cases\/1\/delete\?deletion=7$/);
  await expect(page.getByRole("heading", { name: "Suppression en cours" })).toBeVisible();
  await expect(page.getByText("Elle reste visible dans Activité")).toBeVisible();
  // The case has left the sidebar.
  await expect(page.getByRole("navigation").getByRole("link", { name: /Rançongiciel/ })).toHaveCount(0);

  api.deletion = { ...api.deletion!, status: "running", step: "effacement des données" };
  const step = (text: string) => page.getByRole("listitem").filter({ hasText: text });
  await expect(step("Effacement de la base et des fichiers")).toContainText("en cours");
  await expect(step("Arrêt des envois")).toContainText("fait");
  await expect(step("Contrôle : il ne reste rien")).toContainText("en attente");

  await page.reload();
  await expect(step("Effacement de la base et des fichiers")).toContainText("en cours");

  api.deletion = { ...api.deletion!, status: "done", step: "", finished_at: "2026-12-15T10:42:07Z", report: { checks: ["base de données absente", "répertoire absent", "anciens segments WAL supprimés"] } };
  await expect(page.getByRole("heading", { name: "Dossier supprimé" })).toBeVisible();
  await expect(page.getByRole("listitem")).toHaveText([/base de données absente/, /répertoire absent/, /anciens segments WAL supprimés/]);
  await expect(page.getByRole("link", { name: "Télécharger le procès-verbal" })).toHaveAttribute("href", "/api/deletions/7/report");
  await page.getByRole("link", { name: "Retour aux dossiers" }).click();
  await expect(page).toHaveURL(/\/cases$/);
});

test("une suppression arrêtée dit où, pourquoi, et se relance depuis sa page", async ({ page }) => {
  const api = await mockApi(page);
  api.deletion = deletion({ status: "failed", step: "effacement des données", error: "effacement des fichiers : accès refusé" });
  await page.route("**/api/deletions/7/retry", (r) => {
    api.deletion = deletion({ status: "running", step: "arrêt des traitements" });
    return r.fulfill({ status: 202, json: api.deletion });
  });
  await page.goto("/cases/1/delete?deletion=7");
  await expect(page.getByRole("heading", { name: "Suppression incomplète" })).toBeVisible();
  await expect(page.getByRole("alert")).toContainText("effacement des fichiers : accès refusé");
  await expect(page.getByRole("listitem").filter({ hasText: "Effacement de la base" })).toContainText("arrêtée ici");
  await page.getByRole("button", { name: "Relancer la suppression" }).click();
  await expect(page.getByRole("heading", { name: "Suppression en cours" })).toBeVisible();
});

test("sans le droit de supprimer, ni inventaire ni champ", async ({ page }) => {
  await mockApi(page, "analyst");
  await page.route("**/api/cases/1/inventory", (r) => r.fulfill({ status: 403, json: { error: "permission requise : case.delete" } }));
  await page.goto("/cases/1");
  await page.getByRole("button", { name: "Actions du dossier" }).click();
  await expect(page.getByRole("menuitem", { name: "Supprimer le dossier…" })).toHaveCount(0);
  await page.keyboard.press("Escape");
  // By its address, the page says no and offers nothing to send.
  await page.goto("/cases/1/delete");
  await expect(page.getByText("permission requise : case.delete")).toBeVisible();
  await expect(page.getByRole("button", { name: "Supprimer définitivement" })).toBeDisabled();
});

test("un dossier trop gros pour être mesuré à temps : la taille est un minimum", async ({ page }) => {
  const api = await mockApi(page);
  Object.assign(api.inventory, { disk_partial: true, running: 0, triaged: 0, collections: 1 });
  await page.goto("/cases/1/delete");
  await expect(page.getByRole("listitem").filter({ hasText: "1 collecte : archives" })).toContainText("au moins 57 Go");
  await expect(page.getByRole("listitem").filter({ hasText: "Détections" })).toContainText("1 735");
  await expect(page.getByRole("listitem").filter({ hasText: "Détections" })).not.toContainText("triée");
  await expect(page.getByText("sera arrêté")).toHaveCount(0);
});

test("une suppression incomplète donne sa cause, se relance, puis livre son procès-verbal", async ({ page }) => {
  await mockApi(page);
  const state = await deletions(page, [deletion({ status: "failed", error: "effacement des fichiers : accès refusé" })]);
  await page.route("**/api/deletions/7/retry", (r) => {
    state.items = [deletion({ status: "running", step: "réécriture des tables" })];
    return r.fulfill({ status: 202, json: state.items[0] });
  });
  await page.goto("/cases");
  const row = page.getByRole("row", { name: /Dossier n° 1/ });
  await expect(row).toContainText("Incomplète");
  await expect(row).toContainText("effacement des fichiers : accès refusé");
  await row.getByRole("button", { name: "Relancer" }).click();
  await expect(row).toContainText("réécriture des tables");
  await expect(row.getByRole("link", { name: "Procès-verbal" })).toHaveCount(0);
  state.items = [deletion({ status: "done", finished_at: "2026-12-15T10:01:00Z" })];
  await expect(row).toContainText("Vérifiée");
  await expect(row.getByRole("link", { name: "Procès-verbal" })).toHaveAttribute("href", "/api/deletions/7/report");
});

test("les répertoires et bases orphelins ne s'effacent qu'après confirmation", async ({ page }) => {
  await mockApi(page);
  const state = await deletions(page, [], ["collections/999", "database/dfirlab_case_x"]);
  let erased = 0;
  await page.route("**/api/deletions-actions/erase-orphans", (r) => {
    erased++;
    state.orphans = [];
    return r.fulfill({ json: {} });
  });
  await page.goto("/cases");
  const erase = page.getByRole("button", { name: "Effacer", exact: true });
  const ask = page.getByRole("dialog", { name: "Effacer définitivement ces répertoires et bases ?" });
  await erase.click();
  await expect(ask).toContainText("collections/999");
  await ask.getByRole("button", { name: "Annuler" }).click();
  await expect(ask).toHaveCount(0);
  expect(erased).toBe(0);
  await erase.click();
  await ask.getByRole("button", { name: "Effacer définitivement" }).click();
  await expect(page.getByText("ne correspondent plus à aucun dossier")).toHaveCount(0);
  expect(erased).toBe(1);
});

test("un analyste suit les suppressions sans pouvoir en lancer", async ({ page }) => {
  await mockApi(page, "analyst");
  await deletions(page, [deletion({})], ["collections/999"]);
  await page.goto("/cases");
  await expect(page.getByText("Vérifiée")).toBeVisible();
  await expect(page.getByRole("button", { name: "Effacer", exact: true })).toHaveCount(0);
  await page.goto("/cases/1");
  await page.getByRole("button", { name: "Actions du dossier" }).click();
  await expect(page.getByRole("menuitem", { name: "Clore le dossier" })).toBeVisible();
  await expect(page.getByRole("menuitem", { name: "Supprimer le dossier…" })).toHaveCount(0);
});
