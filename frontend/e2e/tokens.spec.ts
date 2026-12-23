import { expect, test } from "@playwright/test";
import { mockApi } from "./mock";

test("un analyste crée un jeton d'API limité, le voit une fois, puis le révoque", async ({ page }) => {
  const api = await mockApi(page, "analyst");
  await page.goto("/");
  await page.getByRole("button", { name: "Mon compte" }).click();
  await page.getByRole("menuitem", { name: "Jetons d'API…" }).click();
  const dialog = page.getByRole("dialog", { name: "Jetons d'API" });
  await expect(dialog.getByText("Aucun jeton d'API")).toBeVisible();
  await dialog.getByLabel("Nom").fill("MCP portable");
  await dialog.getByLabel("Limiter au rôle").selectOption("viewer");
  await dialog.getByRole("button", { name: "Créer le jeton" }).click();
  await expect(dialog.getByLabel("Nouveau jeton")).toHaveValue("dfl_AbCdEf-secret-montre-une-fois");
  expect(api.sent.at(-1)).toMatchObject({ method: "POST", path: "/tokens", body: { name: "MCP portable", days: 30, role: "viewer" } });
  await expect(dialog.getByRole("row", { name: /MCP portable/ })).toBeVisible();
  await dialog.getByRole("button", { name: "Révoquer" }).click();
  // The question opens over the dialog of the tokens, and gives it back.
  const ask = page.getByRole("dialog", { name: "Révoquer le jeton MCP portable ?" });
  await expect(ask.getByRole("button", { name: "Annuler" })).toBeFocused();
  await ask.getByRole("button", { name: "Révoquer" }).click();
  await expect.poll(() => api.sent.at(-1)).toMatchObject({ method: "DELETE", path: "/tokens/1" });
  await expect(dialog.getByText("Aucun jeton d'API")).toBeVisible();
});
