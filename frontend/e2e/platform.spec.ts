import { expect, test } from "@playwright/test";
import { mockApi } from "./mock";

// The screens of the platform: collectors, sources, rules, accounts. A row
// shows one action; the rest is in its menu, and what removes asks first.

test("une source : le menu range les actions, supprimer demande avant", async ({ page }) => {
  const api = await mockApi(page);
  await page.goto("/sources");
  const row = page.getByRole("row", { name: /Règles YARA internes/ });
  await expect(row.getByRole("button", { name: "Mettre à jour" })).toBeVisible();
  await expect(row.getByRole("button", { name: "Supprimer" })).toHaveCount(0);

  await row.getByRole("button", { name: "Actions de Règles YARA internes" }).click();
  const menu = page.getByRole("menu");
  await expect(menu.getByRole("menuitem")).toHaveText(["Versions installées…", "Désépingler", "Désactiver", "Supprimer…"]);
  await menu.getByRole("menuitem", { name: "Supprimer…" }).click();

  const ask = page.getByRole("dialog", { name: "Supprimer la source Règles YARA internes ?" });
  await expect(ask).toContainText("toutes ses versions installées sont effacés");
  // What removes does not start under Enter.
  await expect(ask.getByRole("button", { name: "Annuler" })).toBeFocused();
  await page.keyboard.press("Escape");
  await expect(ask).toHaveCount(0);
  expect(api.sent).toHaveLength(0);
  // The focus is back where the question came from.
  await expect(row.getByRole("button", { name: "Actions de Règles YARA internes" })).toBeFocused();

  await page.keyboard.press("Enter");
  await page.getByRole("menuitem", { name: "Supprimer…" }).click();
  await ask.getByRole("button", { name: "Supprimer la source" }).click();
  await expect.poll(() => api.sent.at(-1)).toMatchObject({ method: "DELETE", path: "/sources/yara-interne" });
  await expect(row).toHaveCount(0);

  // A source of the platform is not removed.
  await page.getByRole("button", { name: "Actions de SigmaHQ" }).click();
  await expect(page.getByRole("menuitem", { name: "Supprimer…" })).toHaveCount(0);
});

test("la liste des sources tient dans son panneau", async ({ page }) => {
  await mockApi(page);
  await page.setViewportSize({ width: 1100, height: 800 });
  await page.goto("/sources");
  const table = page.getByRole("table").first();
  await expect(table).toBeVisible();
  const wide = await table.evaluate((t) => t.scrollWidth - t.parentElement!.clientWidth);
  expect(wide).toBeLessThanOrEqual(0);
});

test("un compte : désactiver et supprimer sont dans le menu, pas pour soi", async ({ page }) => {
  const api = await mockApi(page);
  await page.goto("/users");
  const mine = page.getByRole("row", { name: /c\.martel/ });
  await expect(mine.getByRole("button", { name: "Modifier" })).toBeVisible();
  await expect(mine.getByRole("button", { name: /^Actions de/ })).toHaveCount(0);

  await page.getByRole("button", { name: "Actions de s.okafor" }).click();
  await page.getByRole("menuitem", { name: "Désactiver le compte" }).click();
  await expect.poll(() => api.sent.at(-1)).toMatchObject({ method: "PATCH", path: "/users/3", body: { disabled: true } });

  await page.getByRole("button", { name: "Actions de stagiaire" }).click();
  await page.getByRole("menuitem", { name: "Supprimer…" }).click();
  const ask = page.getByRole("dialog", { name: "Supprimer le compte stagiaire ?" });
  await expect(ask).toContainText("désactivez le compte");
  await ask.getByRole("button", { name: "Supprimer le compte" }).click();
  await expect.poll(() => api.sent.at(-1)).toMatchObject({ method: "DELETE", path: "/users/4" });
  await expect(page.getByRole("row", { name: /stagiaire/ })).toHaveCount(0);
});

test("un rôle attribué ne se supprime pas, et le menu dit pourquoi", async ({ page }) => {
  const api = await mockApi(page);
  await page.goto("/users");
  await page.getByRole("button", { name: "Rôles" }).click();
  // A built-in role is only copied.
  await expect(page.getByRole("row", { name: /Analyste/ }).getByRole("button")).toHaveText(["Dupliquer"]);

  api.platform.roles.find((r) => r.name === "auditeur")!.users = 2;
  await page.reload();
  await page.getByRole("button", { name: "Rôles" }).click();
  await page.getByRole("button", { name: "Actions du rôle Auditeur externe" }).click();
  const item = page.getByRole("menuitem", { name: /Supprimer/ });
  await expect(item).toHaveAttribute("aria-disabled", "true");
  await expect(item).toContainText("Attribué à des comptes");
  // Playwright will not click what says it is disabled: the click is forced, as a pointer would do it.
  await item.click({ force: true });
  await expect(page.getByRole("dialog")).toHaveCount(0);
  expect(api.sent).toHaveLength(0);
});

test("une règle Sigma se supprime depuis son menu", async ({ page }) => {
  const api = await mockApi(page);
  await page.goto("/sigma");
  await page.getByRole("button", { name: "Actions de Brouillon" }).click();
  await page.getByRole("menuitem", { name: "Supprimer…" }).click();
  await page.getByRole("dialog", { name: "Supprimer Brouillon ?" }).getByRole("button", { name: "Supprimer la règle" }).click();
  await expect.poll(() => api.sent.at(-1)).toMatchObject({ method: "DELETE", path: "/sigma-rules/3" });
  await expect(page.getByRole("row", { name: /Brouillon/ })).toHaveCount(0);
});

test("un collecteur : télécharger d'abord, le reste dans le menu", async ({ page }) => {
  const api = await mockApi(page);
  await page.goto("/collectors/1");
  await expect(page.getByRole("link", { name: "Télécharger" })).toBeVisible();
  await page.getByRole("button", { name: "Actions du collecteur" }).click();
  await expect(page.getByRole("menuitem")).toHaveText(["Export pour un serveur Velociraptor (ZIP)", "Regénérer avec les versions actuelles", "Supprimer le collecteur…"]);
  await page.getByRole("menuitem", { name: "Supprimer le collecteur…" }).click();
  await page.getByRole("dialog", { name: "Supprimer Postes Windows, triage rapide ?" }).getByRole("button", { name: "Supprimer le collecteur" }).click();
  await expect.poll(() => api.sent.at(-1)).toMatchObject({ method: "DELETE", path: "/collectors/1" });
  await expect(page).toHaveURL(/\/collectors$/);
});

test("relancer une collecte demande, sans être une suppression", async ({ page }) => {
  const api = await mockApi(page);
  await page.goto("/collections/11");
  await page.getByRole("button", { name: "Actions de la collecte" }).click();
  await page.getByRole("menuitem", { name: /Ré-extraire/ }).click();
  const ask = page.getByRole("dialog", { name: "Ré-extraire l'archive et relancer les analyses ?" });
  await expect(ask).toContainText("Le tri des détections est conservé");
  // Nothing is lost: the action is the default.
  await expect(ask.getByRole("button", { name: "Ré-extraire et relancer" })).toBeFocused();
  await page.keyboard.press("Enter");
  await expect.poll(() => api.sent.at(-1)).toMatchObject({ method: "POST", path: "/collections/11/analyze", body: { reingest: true } });
});

test("un lecteur ne voit ni bouton ni menu d'action", async ({ page }) => {
  await mockApi(page, "viewer");
  for (const path of ["/sigma", "/yara", "/library", "/iocs"]) {
    await page.goto(path);
    await expect(page.getByRole("row").nth(1)).toBeVisible();
    await expect(page.getByRole("button", { name: /^Actions d/ })).toHaveCount(0);
    await expect(page.getByRole("button", { name: "Modifier" })).toHaveCount(0);
  }
});
