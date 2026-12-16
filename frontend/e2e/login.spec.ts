import { expect, Page, test } from "@playwright/test";
import { mockApi } from "./mock";

const signedOut = (page: Page, local: string) =>
  Promise.all([
    page.route("**/api/auth/me", (r) => r.fulfill({ status: 401, json: { error: "authentification requise" } })),
    page.route("**/api/auth/config", (r) => r.fulfill({ json: { oidc: { label: "Microsoft Entra ID", login: "/api/auth/oidc/login" }, local } })),
  ]);

test("la connexion Entra ID est proposée, et son échec expliqué", async ({ page }) => {
  await signedOut(page, "on");
  await page.goto("/?sso_error=collision");
  await expect(page.getByRole("link", { name: "Se connecter avec Microsoft Entra ID" })).toHaveAttribute("href", "/api/auth/oidc/login");
  await expect(page.getByText(/Un compte local porte déjà ce nom/)).toBeVisible();
  // The code leaves the address: a reload does not show it again.
  await expect(page).toHaveURL(/\/$/);
});

test("sans fournisseur d'identité, seul le compte local est proposé", async ({ page }) => {
  await page.route("**/api/auth/me", (r) => r.fulfill({ status: 401, json: { error: "authentification requise" } }));
  // Whatever LOCAL_LOGIN says, an administrator must be able to sign in.
  await page.route("**/api/auth/config", (r) => r.fulfill({ json: { oidc: null, local: "admin" } }));
  await page.goto("/");
  await expect(page.getByRole("button", { name: "Se connecter" })).toBeVisible();
  await expect(page.getByRole("link", { name: /Se connecter avec/ })).toHaveCount(0);
});

test("avec Entra ID, le mot de passe est réservé au compte de secours", async ({ page }) => {
  await signedOut(page, "admin");
  await page.goto("/?sso_error=not_allowed");
  await expect(page.getByText(/aucun groupe autorisé/)).toBeVisible();
  await expect(page.getByLabel("Mot de passe")).toHaveCount(0);
  await page.getByRole("button", { name: "Compte de secours (administrateur)" }).click();
  await expect(page.getByLabel("Mot de passe")).toBeVisible();
  await expect(page.getByRole("button", { name: "Se connecter", exact: true })).toBeVisible();
});

test("sans connexion locale, seul Entra ID est proposé", async ({ page }) => {
  await signedOut(page, "off");
  await page.goto("/");
  await expect(page.getByRole("link", { name: "Se connecter avec Microsoft Entra ID" })).toBeVisible();
  await expect(page.getByLabel("Mot de passe")).toHaveCount(0);
  await expect(page.getByRole("button", { name: /Compte de secours/ })).toHaveCount(0);
});

test("l'administrateur associe un groupe Entra ID à un rôle et les ordonne", async ({ page }) => {
  await mockApi(page);
  const mappings = [
    { id: 1, value: "8f1c0d2e-analystes", label: "SOC Analystes", role: "analyst", role_label: "Analyste", position: 1, accounts: 4 },
    { id: 2, value: "51aa9e07-lecteurs", label: "Direction", role: "viewer", role_label: "Lecteur", position: 2, accounts: 2 },
  ];
  const sent: { method: string; url: string; body: any }[] = [];
  await page.route("**/api/auth/config", (r) => r.fulfill({ json: { oidc: { label: "Entra ID", login: "/api/auth/oidc/login" }, local: "admin" } }));
  await page.route("**/api/roles", (r) =>
    r.fulfill({
      json: [
        { name: "viewer", label: "Lecteur", description: "", builtin: true, all_permissions: false, permissions: ["case.read"], users: 0, memberships: 0 },
        { name: "analyst", label: "Analyste", description: "", builtin: true, all_permissions: false, permissions: [], users: 0, memberships: 0 },
      ],
    }),
  );
  await page.route("**/api/sso/**", (r) => {
    const req = r.request();
    if (req.method() !== "GET") {
      sent.push({ method: req.method(), url: new URL(req.url()).pathname, body: req.postDataJSON() });
      return r.fulfill({ status: req.method() === "POST" ? 201 : 204, json: {} });
    }
    return r.fulfill({ json: { claim: "groups", mappings, seen: [{ value: "c3d4-inconnu", accounts: 1 }] } });
  });
  await page.goto("/users");
  await page.getByRole("button", { name: "Groupes Entra ID" }).click();
  await expect(page.getByText("SOC Analystes")).toBeVisible();
  await page.getByRole("button", { name: "Descendre" }).first().click();
  await expect.poll(() => sent.at(-1)).toEqual({ method: "POST", url: "/api/sso/groups-order", body: { ids: [2, 1] } });
  await page.getByRole("button", { name: "Associer à un rôle" }).click();
  const dialog = page.getByRole("dialog", { name: "Nouvelle correspondance" });
  await expect(dialog.getByLabel(/^Groupe/)).toHaveValue("c3d4-inconnu");
  await dialog.getByLabel(/^Libellé/).fill("Prestataires");
  await dialog.getByRole("radio", { name: /Lecteur/ }).check();
  await dialog.getByRole("button", { name: "Enregistrer" }).click();
  await expect.poll(() => sent.at(-1)).toEqual({
    method: "POST",
    url: "/api/sso/groups",
    body: { value: "c3d4-inconnu", label: "Prestataires", role: "viewer" },
  });
});
