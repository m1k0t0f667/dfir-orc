import { expect, test } from "@playwright/test";

test("la connexion Entra ID est proposée, et son échec expliqué", async ({ page }) => {
  await page.route("**/api/auth/me", (r) => r.fulfill({ status: 401, json: { error: "authentification requise" } }));
  await page.route("**/api/auth/config", (r) =>
    r.fulfill({ json: { oidc: { label: "Microsoft Entra ID", login: "/api/auth/oidc/login" } } }),
  );
  await page.goto("/?sso_error=collision");
  await expect(page.getByRole("link", { name: "Se connecter avec Microsoft Entra ID" })).toHaveAttribute("href", "/api/auth/oidc/login");
  await expect(page.getByText(/Un compte local porte déjà ce nom/)).toBeVisible();
  // The code leaves the address: a reload does not show it again.
  await expect(page).toHaveURL(/\/$/);
});

test("sans fournisseur d'identité, seul le compte local est proposé", async ({ page }) => {
  await page.route("**/api/auth/me", (r) => r.fulfill({ status: 401, json: { error: "authentification requise" } }));
  await page.route("**/api/auth/config", (r) => r.fulfill({ json: { oidc: null } }));
  await page.goto("/");
  await expect(page.getByRole("button", { name: "Se connecter" })).toBeVisible();
  await expect(page.getByRole("link", { name: /Se connecter avec/ })).toHaveCount(0);
});
