import { expect, Page, test } from "@playwright/test";
import { Mock, mockApi } from "./mock";

// The tests run on Linux: Ctrl+K there, ⌘K on a Mac.
const OPEN = "Control+k";
const palette = (p: Page) => p.getByRole("dialog", { name: "Palette de commandes" });
const field = (p: Page) => palette(p).getByRole("combobox");
const options = (p: Page) => palette(p).getByRole("option");
const chosen = (p: Page) => palette(p).locator("[aria-selected=true]");
// The keys are listened to once the frame is there.
const ready = (p: Page) => expect(p.getByRole("button", { name: "Rechercher ou lancer une commande" })).toBeVisible();
const rows = (p: Page) => p.getByRole("listbox").first().getByRole("option");

let api: Mock;
test.beforeEach(async ({ page }) => {
  api = await mockApi(page);
});

test("la palette s'ouvre au clavier, mène à un écran et rend le focus", async ({ page }) => {
  await page.goto("/cases/1?tab=findings");
  await expect(rows(page)).toHaveCount(16);
  await page.keyboard.press(OPEN);
  await expect(field(page)).toBeFocused();
  // Without a word: the views of the case first, each with its keys.
  await expect(palette(page).locator(".palette-group").first()).toHaveText(/Rançongiciel, Ateliers Morvan/);
  await expect(options(page).first()).toHaveText("DétectionsGD");
  await expect(chosen(page)).toHaveText(/^Détections/);
  await page.keyboard.press("ArrowUp");
  await expect(chosen(page)).toHaveText("Se déconnecter");
  await page.keyboard.press("ArrowDown");
  await expect(chosen(page)).toHaveText(/^Détections/);

  // Accents and case do not matter.
  await field(page).fill("regles y");
  await expect(chosen(page)).toHaveText("Règles YARA");
  await field(page).fill("timel");
  await expect(chosen(page)).toHaveText("TimelineGT");
  await page.keyboard.press("Enter");
  await expect(palette(page)).toBeHidden();
  await expect(page).toHaveURL(/tab=timeline$/);

  // The same key closes it; Escape too, and the focus goes back where it was.
  await page.keyboard.press(OPEN);
  await expect(palette(page)).toBeVisible();
  await page.keyboard.press(OPEN);
  await expect(palette(page)).toBeHidden();
  const button = page.getByRole("button", { name: "Rechercher ou lancer une commande" });
  await button.click();
  await field(page).fill("zz");
  await expect(palette(page)).toContainText("Aucune commande ni dossier ne contient « zz ».");
  await page.keyboard.press("Enter");
  await expect(palette(page)).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(palette(page)).toBeHidden();
  await expect(button).toBeFocused();
});

test("une IP collée, même neutralisée, propose d'abord de pivoter", async ({ page }) => {
  await page.goto("/cases/1?tab=findings");
  await ready(page);
  await page.keyboard.press(OPEN);
  await field(page).fill(" 203[.]0[.]113[.]47 ");
  await expect(palette(page).locator(".palette-group").first()).toHaveText("Reconnu comme adresse IP");
  await expect(options(page)).toHaveText(["Pivoter sur 203.0.113.47", "Surligner dans la timeline", "Ajouter aux IOC du dossier"]);
  await page.keyboard.press("Enter");
  await expect(page).toHaveURL(/tab=pivot&q=203\.0\.113\.47$/);
  await expect(page.getByRole("textbox").first()).toHaveValue("203.0.113.47");

  // From the pivot itself, another value replaces the first one.
  await page.keyboard.press(OPEN);
  await field(page).fill("hxxps://paiement.example/maj");
  await expect(palette(page).locator(".palette-group").first()).toHaveText("Reconnu comme URL");
  await page.keyboard.press("Enter");
  await expect(page.getByRole("textbox").first()).toHaveValue("https://paiement.example/maj");

  await page.keyboard.press(OPEN);
  for (const [text, kind] of [
    ["2001:db8::47", "adresse IP"],
    ["d41d8cd98f00b204e9800998ecf8427e", "hash MD5"],
    ["E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855", "hash SHA-256"],
    ["intranet.ateliers-morvan[.]example", "domaine"],
    ["facture.pdf.exe", "nom de fichier"],
  ]) {
    await field(page).fill(text);
    await expect(palette(page).locator(".palette-group").first()).toHaveText(`Reconnu comme ${kind}`);
  }
  // Plain words, an hour, an address out of range: searched for, after the commands.
  for (const text of ["12:30:45", "999.1.1.1", "svc_sauvegarde"]) {
    await field(page).fill(text);
    await expect(palette(page).locator(".palette-group")).toHaveText(["Dans ce dossier"]);
    await expect(options(page)).toHaveText([`Pivoter sur ${text}`, "Surligner dans la timeline"]);
  }
  await field(page).fill("tim");
  await expect(palette(page).locator(".palette-group").last()).toHaveText("Dans ce dossier");
  await expect(chosen(page)).toHaveText("TimelineGT");
  // Two letters are not worth a search.
  await field(page).fill("ti");
  await expect(palette(page)).not.toContainText("Pivoter sur");
});

test("surligner depuis la palette ouvre la timeline sur la première occurrence", async ({ page }) => {
  await page.goto("/cases/1");
  await ready(page);
  await page.keyboard.press(OPEN);
  await field(page).fill("203.0.113.47");
  await options(page).filter({ hasText: "Surligner dans la timeline" }).click();
  await expect(page).toHaveURL(/tab=timeline&q=203\.0\.113\.47$/);
  await expect(page.locator(".tl-row.current")).toContainText("POST /intranet");
});

test("ajouter aux IOC garde la palette ouverte et dit ce qui est fait", async ({ page }) => {
  await page.goto("/cases/1");
  await ready(page);
  await page.keyboard.press(OPEN);
  await field(page).fill("203.0.113.47");
  await options(page).filter({ hasText: "Ajouter aux IOC du dossier" }).click();
  await expect(palette(page).getByRole("status")).toHaveText("Ajouté aux IOC du dossier (IP) : 203.0.113.47. La recherche est relancée sur ses collectes.");
  expect(api.sent).toEqual([{ method: "POST", path: "/iocs", body: { case_id: 1, value: "203.0.113.47" } }]);
  await expect(field(page)).toBeFocused();

  await mockApi(page, "viewer");
  await page.reload();
  await ready(page);
  await page.keyboard.press(OPEN);
  await field(page).fill("203.0.113.47");
  await expect(options(page)).toHaveText(["Pivoter sur 203.0.113.47", "Surligner dans la timeline"]);
});

test("un nom de dossier y mène ; sans dossier ouvert, une IP propose les dossiers", async ({ page }) => {
  await page.goto("/");
  await ready(page);
  await page.keyboard.press(OPEN);
  await expect(palette(page).locator(".palette-group").first()).toHaveText("Aller à");
  await field(page).fill("198.51.100.7");
  await expect(palette(page).locator(".palette-group")).toHaveText(["Reconnu comme adresse IP"]);
  await expect(options(page)).toHaveText([/^Pivoter dans « INC-2026-058/, /^Pivoter dans « INC-2026-061/, /^Pivoter dans « Poste nomade/]);
  // Plain words are not offered to every case.
  await field(page).fill("hameconnage");
  await expect(options(page)).toHaveText(["INC-2026-049 — Hameçonnage ciblé, direction financièreclos"]);
  await field(page).fill("messagerie");
  await page.keyboard.press("Enter");
  await expect(page).toHaveURL(/\/cases\/2$/);
  await page.keyboard.press(OPEN);
  await field(page).fill("INC-2026");
  await expect(options(page)).toHaveText([/Rançongiciel/, /Messagerie.*ouvert ici/, /Hameçonnage.*clos/, "Pivoter sur INC-2026", "Surligner dans la timeline"]);
});

test("G puis D, T ou O change d'écran, sauf pendant une saisie", async ({ page }) => {
  await page.goto("/cases/1?tab=findings");
  await expect(rows(page)).toHaveCount(16);
  await page.keyboard.press("g");
  await page.keyboard.press("t");
  await expect(page).toHaveURL(/\/cases\/1\?tab=timeline$/);
  await expect(page.locator(".tl-row").first()).toBeVisible();
  await page.keyboard.press("g");
  await page.keyboard.press("d");
  await expect(page).toHaveURL(/\/cases\/1\?tab=findings$/);
  await expect(rows(page)).toHaveCount(16);

  // T alone keeps its meaning on this screen, and so does G followed too late.
  await page.keyboard.press("g");
  await page.waitForTimeout(1100);
  await page.keyboard.press("t");
  await expect(page).toHaveURL(/tab=timeline&host=\d+&from=/);
  await page.goBack();
  await expect(rows(page)).toHaveCount(16);

  await page.keyboard.press("/");
  await page.keyboard.type("go");
  await expect(page).toHaveURL(/tab=findings/);
  await page.keyboard.press("Escape");
  await page.keyboard.press("g");
  await page.keyboard.press("o");
  await expect(page).toHaveURL(/\/cases$/);
  // The case stays the current one: its views are still one key away.
  await page.keyboard.press("g");
  await page.keyboard.press("d");
  await expect(page).toHaveURL(/\/cases\/1\?tab=findings$/);
});

test("? liste les raccourcis, et la palette y mène", async ({ page }) => {
  await page.goto("/cases/1?tab=findings");
  await expect(rows(page)).toHaveCount(16);
  await page.keyboard.press("?");
  const help = page.getByRole("dialog", { name: "Raccourcis clavier" });
  await expect(help).toContainText("Annuler le dernier tri");
  await expect(help.getByRole("heading", { level: 3 })).toHaveText(["Partout", "Listes", "Détections", "Timeline"]);
  // Keys of the screen below do nothing meanwhile.
  await page.keyboard.press("v");
  await page.keyboard.press(OPEN);
  await expect(palette(page)).toBeHidden();
  await page.keyboard.press("Escape");
  await expect(help).toBeHidden();
  expect(api.sent).toEqual([]);

  await page.keyboard.press(OPEN);
  await field(page).fill("raccour");
  await page.keyboard.press("Enter");
  await expect(help).toBeVisible();
  await expect(palette(page)).toBeHidden();
  // Not while typing.
  await page.keyboard.press("Escape");
  await page.keyboard.press("/");
  await page.keyboard.type("?");
  await expect(help).toBeHidden();
});

test("la palette propose ce que l'écran sait faire : trier la règle courante, annuler", async ({ page }) => {
  await page.goto("/cases/1?tab=findings");
  await expect(rows(page)).toHaveCount(16);
  await page.keyboard.press("j");
  const title = page.getByRole("region", { name: "Détail de la détection" }).getByRole("heading", { level: 2 });
  await expect(title).not.toHaveText("Web shell ASPX créé sous inetpub");
  const rule = (await title.textContent())!;
  await page.keyboard.press(OPEN);
  await expect(palette(page).locator(".palette-group").nth(1)).toHaveText(`Règle « ${rule} »`);
  await field(page).fill("faux");
  await expect(chosen(page)).toHaveText("Qualifier : faux positifF");
  await page.keyboard.press("Enter");
  await expect(palette(page)).toBeHidden();
  await expect(rows(page)).toHaveCount(15);
  expect(api.sent.at(-1)).toMatchObject({ path: "/findings/triage", body: { status: "false_positive", rule: { rule_title: rule } } });

  await page.keyboard.press(OPEN);
  await field(page).fill("annuler");
  await page.keyboard.press("Enter");
  await expect(rows(page)).toHaveCount(16);
  await expect(title).toHaveText(rule);

  // A reader is offered what a reader can do.
  await mockApi(page, "viewer");
  await page.reload();
  await expect(rows(page)).toHaveCount(16);
  await page.keyboard.press(OPEN);
  await field(page).fill("qualifier");
  await expect(options(page)).toHaveText(["Pivoter sur qualifier", "Surligner dans la timeline"]);
  await field(page).fill("la timeline");
  await expect(chosen(page)).toHaveText("Voir dans la timelineT");
});

test("les commandes de la timeline : replier l'activité, effacer les filtres", async ({ page }) => {
  await page.goto("/cases/1?tab=timeline&q=203.0.113.47");
  await expect(page.locator(".tl-row.current")).toContainText("POST /intranet");
  await expect(page.locator(".lane").first()).toBeVisible();
  await page.keyboard.press(OPEN);
  await field(page).fill("activite");
  await expect(chosen(page)).toHaveText("Replier l'activité par machine");
  await page.keyboard.press("Enter");
  await expect(page.locator(".lane")).toHaveCount(0);
  await page.keyboard.press(OPEN);
  await field(page).fill("occurrence suiv");
  await page.keyboard.press("Enter");
  await expect(page.locator(".tl-row.current")).toContainText("21:47:12");
  await page.keyboard.press(OPEN);
  await field(page).fill("effacer");
  await page.keyboard.press("Enter");
  await expect(page).toHaveURL(/tab=timeline$/);
});

test.describe("téléphone", () => {
  test.use({ viewport: { width: 390, height: 844 } });
  test("la palette s'ouvre depuis le menu et tient dans l'écran", async ({ page }) => {
    await page.goto("/cases/1?tab=findings");
    await page.getByRole("button", { name: "Menu", exact: true }).click();
    await page.getByRole("button", { name: "Rechercher ou lancer une commande" }).click();
    await expect(field(page)).toBeFocused();
    const box = (await palette(page).boundingBox())!;
    expect(box.x).toBeGreaterThanOrEqual(0);
    expect(box.x + box.width).toBeLessThanOrEqual(390);
    expect(box.y + box.height).toBeLessThanOrEqual(844);
    await field(page).fill("tous");
    await page.keyboard.press("Enter");
    await expect(page).toHaveURL(/\/cases$/);
    await expect(page.getByRole("navigation", { name: "Navigation principale" })).toBeHidden();
  });
});
