import { expect, test } from "@playwright/test";
import { mockApi } from "./mock";

test("une collecte ne s'importe que dans un dossier", async ({ page }) => {
  await mockApi(page);
  await page.goto("/collections");
  await page.getByRole("button", { name: "Importer une collecte" }).click();
  const dialog = page.getByRole("dialog");
  await dialog.locator("input[type=file]").setInputFiles("package.json");
  const send = dialog.getByRole("button", { name: "Importer et analyser" });
  await expect(send).toBeDisabled();
  await dialog.getByLabel("Dossier").selectOption({ label: "INC-2026-061 — Messagerie compromise, cabinet Roussel" });
  await expect(send).toBeEnabled();
});

test("un collecteur demande son dossier", async ({ page }) => {
  const api = await mockApi(page);
  await page.route("**/api/velociraptor/catalog", (r) =>
    r.fulfill({ json: { catalog: { velociraptor_version: "", definitions: {}, updated_at: "", artifacts: [] }, targets: [] } }),
  );
  await page.route("**/api/uac/profiles", (r) =>
    r.fulfill({ json: { version: "3.2.0", profiles: [{ name: "ir_triage", description: "Triage.", artifacts: 12 }] } }),
  );
  await page.goto("/collectors/new");
  await page.getByRole("button", { name: /^UAC/ }).click();
  await page.getByRole("button", { name: "Générer le collecteur" }).click();
  await expect(page.getByRole("alert")).toHaveText("Choisissez le dossier du collecteur.");
  await expect(page.getByRole("combobox", { name: /^Dossier/ })).toBeFocused();
  expect(api.sent).toEqual([]);
  await page.getByRole("combobox", { name: /^Dossier/ }).selectOption("2");
  await expect(page.getByRole("alert")).toHaveCount(0);
  await page.getByRole("button", { name: "Générer le collecteur" }).click();
  await expect.poll(() => api.sent[0]?.body.case_id).toBe(2);
});

test("une collecte déplacée est suivie jusque dans son nouveau dossier", async ({ page }) => {
  const api = await mockApi(page);
  await page.goto("/collections/11?tab=findings");
  const actions = page.getByRole("button", { name: "Actions de la collecte" });
  await actions.click();
  await page.getByRole("menuitem", { name: "Déplacer vers un autre dossier…" }).click();
  const dialog = page.getByRole("dialog");
  const choice = dialog.getByLabel("Nouveau dossier");
  await expect(choice.locator("option", { hasText: "Ateliers Morvan" })).toHaveCount(0);
  await choice.selectOption("2");
  await dialog.getByRole("button", { name: "Déplacer" }).click();
  await expect(dialog).toHaveCount(0);
  expect(api.sent).toEqual([{ method: "PATCH", path: "/collections/11", body: { case_id: 2 } }]);
  await expect(page.getByText("Déplacement", { exact: true })).toBeVisible();
  await expect(actions).toHaveCount(0);
  Object.assign(api.collections[0], { status: "ready", case_id: 2, case_name: api.cases[1].name });
  await expect(page.getByRole("button", { name: /Changer de dossier/ })).toContainText("Messagerie compromise");
  await expect(actions).toBeVisible();
});

test("un dossier en conversion s'ouvre dès qu'il est prêt", async ({ page }) => {
  const api = await mockApi(page);
  api.cases[0].state = "legacy";
  Object.assign(api.cases[1], { state: "legacy", state_error: "espace disque insuffisant" });
  await page.goto("/cases");
  await expect(page.getByRole("listitem").filter({ hasText: "Rançongiciel" })).toContainText("Conversion");
  await expect(page.getByRole("listitem").filter({ hasText: "Messagerie" })).toContainText("Conversion échouée");
  await page.goto("/cases/2");
  await expect(page.getByText("espace disque insuffisant")).toBeVisible();
  await page.goto("/cases/1");
  await expect(page.getByText("Conversion en cours.")).toBeVisible();
  api.cases[0].state = "ready";
  await expect(page.getByRole("heading", { name: "Machines et collectes" })).toBeVisible();
  await expect(page.getByRole("link", { name: "SRV-IIS01_2026-12-04" })).toBeVisible();
});

test("le journal du dossier est réservé aux administrateurs", async ({ page }) => {
  await mockApi(page);
  await page.route("**/api/cases/1/audit", (r) =>
    r.fulfill({ json: [{ id: 1, username: "c.martel", action: "collection.upload", target: "SRV-IIS01.zip", details: {}, created_at: "2026-12-04T09:12:00Z" }] }),
  );
  await page.goto("/cases/1");
  await page.getByRole("button", { name: "Actions du dossier" }).click();
  await page.getByRole("menuitem", { name: "Journal du dossier…" }).click();
  await expect(page.getByRole("dialog")).toContainText("SRV-IIS01.zip");
});
