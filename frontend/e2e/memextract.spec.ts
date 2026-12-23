import { expect, Page, test } from "@playwright/test";
import { Mock, mockApi } from "./mock";

const drawer = (p: Page) => p.getByRole("dialog").filter({ has: p.getByRole("heading", { name: "Extraire de la mémoire" }) });
const zone = (p: Page) => p.getByRole("region", { name: "Extraction depuis la mémoire" });
const items = (p: Page) => zone(p).locator(".extracts > li");

let api: Mock;
test.beforeEach(async ({ page }) => {
  api = await mockApi(page);
});

async function open(page: Page, name: string) {
  await page.goto("/collections/12?tab=processes");
  await page.getByRole("row", { name: new RegExp(name) }).click();
  await page.locator(".ptree-node.focus .clickable").click();
}

test("un processus vu en mémoire : extraire son exécutable, suivre, télécharger, supprimer", async ({ page }) => {
  await open(page, "explorer.exe");
  await expect(drawer(page)).toBeVisible();
  await expect(zone(page).getByRole("button")).toHaveText(["Exécutable", "Régions suspectes", "Fichiers chargés"]);
  await expect(zone(page)).toContainText("mot de passe infected");
  await expect(items(page)).toHaveCount(0);

  await zone(page).getByRole("button", { name: "Exécutable" }).click();
  expect(api.sent).toEqual([{ method: "POST", path: "/collections/12/memory/extracts", body: { pid: 4812, kind: "exe", image: "memoire/PC-COMPTA-07.raw", process: "explorer.exe" } }]);
  // The same extraction cannot be asked twice while it runs; another kind can.
  await expect(items(page)).toContainText(["En attente"]);
  await expect(zone(page).getByRole("button", { name: "Exécutable" })).toBeDisabled();
  await expect(zone(page).getByRole("button", { name: "Régions suspectes" })).toBeEnabled();

  // The page follows the work by itself until it is done.
  await expect(items(page)).toContainText(["1 fichier, 5.0 Mo"], { timeout: 15000 });
  await expect(items(page).first()).toContainText("demandée par c.martel");
  await expect(zone(page).getByRole("button", { name: "Exécutable" })).toBeEnabled();
  await expect(items(page).getByRole("link", { name: "Télécharger" })).toHaveAttribute("href", "/api/collections/12/memory/extracts/1/download");
  await items(page).getByText("Fichiers et empreintes SHA-256").click();
  await expect(items(page).locator(".extract-files li")).toContainText(["4812.explorer.exe.0x7ff6a0000000.dmp"]);
  await expect(items(page).locator(".extract-files li")).toContainText(["9f2c9f2c"]);

  // Nothing found is said as such, with nothing to download.
  await zone(page).getByRole("button", { name: "Régions suspectes" }).click();
  await expect(items(page)).toHaveCount(2);
  await expect(items(page).first()).toContainText("Rien à extraire", { timeout: 15000 });
  await expect(items(page).first().getByRole("link", { name: "Télécharger" })).toHaveCount(0);

  // What Volatility says of a file (the path behind a mapping) is shown with it.
  await zone(page).getByRole("button", { name: "Fichiers chargés" }).click();
  await expect(items(page).first()).toContainText("1 fichier", { timeout: 15000 });
  await items(page).first().getByText("Fichiers et empreintes SHA-256").click();
  await expect(items(page).first().locator(".extract-files li")).toContainText(["\\Windows\\System32\\ntdll.dll"]);
  await items(page).first().getByRole("button", { name: "Supprimer" }).click();
  await page.getByRole("dialog", { name: "Supprimer cette extraction ?" }).getByRole("button", { name: "Supprimer" }).click();
  await expect(items(page)).toHaveCount(2);

  await items(page).first().getByRole("button", { name: "Supprimer" }).click();
  const ask = page.getByRole("dialog", { name: "Supprimer cette extraction ?" });
  await expect(ask).toContainText("L'image mémoire reste en place");
  await ask.getByRole("button", { name: "Supprimer" }).click();
  await expect(items(page)).toHaveCount(1);
  expect(api.sent.at(-1)).toEqual({ method: "DELETE", path: "/collections/12/memory/extracts/2", body: null });
  await expect(items(page).first()).toContainText("Exécutable");
});

test("un processus connu des seuls journaux n'offre pas d'extraction", async ({ page }) => {
  await open(page, "services.exe");
  await expect(page.getByRole("dialog").getByRole("heading", { name: "services.exe" })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Extraire de la mémoire" })).toHaveCount(0);
});

test("un lecteur voit les extractions sans pouvoir en demander ni en télécharger", async ({ page }) => {
  api = await mockApi(page, "viewer");
  api.extracts.push({ id: 1, image: "memoire/PC-COMPTA-07.raw", os: "windows", kind: "exe", pid: 4812, process: "explorer.exe", status: "failed", error: "windows.pslist.PsList : symboles introuvables", files: [], size: 0, requested_by: "l.nguyen", requested_at: "2026-12-15T10:00:00Z", finished_at: "2026-12-15T10:01:00Z" });
  await open(page, "explorer.exe");
  await expect(items(page)).toHaveCount(1);
  await expect(items(page).first()).toContainText("Échec");
  await expect(items(page).first()).toContainText("symboles introuvables");
  await expect(zone(page).getByRole("button")).toHaveCount(0);
  await expect(zone(page).getByRole("link")).toHaveCount(0);
});
