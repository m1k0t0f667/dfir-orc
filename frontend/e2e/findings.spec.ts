import { expect, Page, test } from "@playwright/test";
import { Mock, mockApi } from "./mock";

const FINDINGS = "/cases/1?tab=findings";
const list = (p: Page) => p.getByRole("listbox");
const rows = (p: Page) => list(p).getByRole("option");
const current = (p: Page) => p.locator(".f-row.current");
const detail = (p: Page) => p.getByRole("region", { name: "Détail de la détection" });

let api: Mock;
test.beforeEach(async ({ page }) => {
  api = await mockApi(page);
});
test.afterEach(async ({ page }) => {
  // Panels scroll, the page never does.
  expect(await page.evaluate(() => document.documentElement.scrollHeight - innerHeight)).toBeLessThanOrEqual(0);
});

test("la liste et la preuve tiennent côte à côte, sans défiler", async ({ page }) => {
  await page.goto(FINDINGS);
  await expect(rows(page)).toHaveCount(16); // one rule is already in progress
  await expect(rows(page).last()).toBeInViewport({ ratio: 1 });
  await expect(detail(page).getByRole("heading", { level: 2 })).toHaveText("Web shell ASPX créé sous inetpub");
  await expect(detail(page).locator(".occurrences button")).toHaveCount(2);
  for (const b of await rows(page).all()) expect((await b.boundingBox())!.height).toBe(32);
});

test("J, K et les flèches parcourent les règles ; l'adresse suit", async ({ page }) => {
  await page.goto(FINDINGS);
  await expect(current(page)).toContainText("Web shell");
  await page.keyboard.press("j");
  await page.keyboard.press("ArrowDown");
  await page.keyboard.press("J");
  await page.keyboard.press("k");
  await expect(current(page)).toContainText("LSASS");
  await expect(detail(page)).toContainText("rundll32.exe → lsass.exe");
  await expect(list(page)).toHaveAttribute("aria-activedescendant", (await current(page).getAttribute("id"))!);
  await expect(page).toHaveURL(/st=new.*rule=LSASS/);
  await page.reload();
  await expect(current(page)).toContainText("LSASS");
  await expect(rows(page)).toHaveCount(16);
});

test("une réponse en retard ne remplace pas la preuve affichée", async ({ page }) => {
  api.delay = (u) => (u.searchParams.get("rule")?.startsWith("Shadow") ? 900 : 0);
  await page.goto(FINDINGS);
  await expect(detail(page)).toContainText("img_0412.aspx");
  const slow = page.waitForResponse((r) => r.url().includes("rule=Shadow"));
  await page.keyboard.press("j");
  await page.waitForRequest((r) => r.url().includes("rule=Shadow"));
  await page.keyboard.press("j");
  await expect(detail(page)).toContainText("lsass.exe");
  await slow;
  await page.waitForTimeout(50);
  await expect(detail(page)).toContainText("lsass.exe");
  await expect(detail(page)).not.toContainText("vssadmin");
});

test("les filtres sont dans l'adresse et survivent à un changement de vue", async ({ page }) => {
  await page.goto(FINDINGS);
  await page.getByLabel("Moteur").selectOption("hayabusa");
  await page.getByRole("button", { name: "Élevée" }).click();
  await expect(rows(page)).toHaveCount(2);
  await expect(page).toHaveURL(/engine=hayabusa/);
  const side = page.getByRole("navigation", { name: "Navigation principale" });
  await side.getByRole("link", { name: "Timeline" }).click();
  await expect(page.getByRole("listbox", { name: "Événements" }).getByRole("option")).toHaveCount(200);
  await side.getByRole("link", { name: "Détections" }).click();
  await expect(rows(page)).toHaveCount(2);
  await expect(page.getByLabel("Moteur")).toHaveValue("hayabusa");
  await page.getByRole("button", { name: "Effacer les filtres" }).click();
  await expect(rows(page)).toHaveCount(16);
});

test("deux filtres posés coup sur coup se cumulent", async ({ page }) => {
  await page.goto(FINDINGS);
  await expect(rows(page)).toHaveCount(16);
  // Same tick: the second click runs before the first one has been rendered.
  await page.evaluate(() => {
    const button = (name: string) => [...document.querySelectorAll("button")].find((b) => (b.title || b.innerText).startsWith(name))!;
    button("Toutes").click();
    button("Critique").click();
  });
  await expect(page).toHaveURL(/st=all/);
  await expect(page).toHaveURL(/sev=critical/);
});

test("/ cherche, et ce qu'on cherche est surligné", async ({ page }) => {
  await page.goto(FINDINGS);
  await expect(rows(page)).toHaveCount(16);
  await page.keyboard.press("/");
  await page.keyboard.type("psexe");
  await page.keyboard.press("Enter");
  await expect(rows(page)).toHaveCount(1);
  await expect(current(page).locator("mark")).toHaveText("PsExe");
  await expect(detail(page).locator("dd mark").first()).toHaveText("PSEXE");
  // The field gave the keyboard back.
  await expect(page.getByLabel("Rechercher dans les détections")).not.toBeFocused();
  await page.getByRole("button", { name: "Effacer la recherche" }).click();
  await expect(rows(page)).toHaveCount(16);
});

test("trier une règle ne touche que ce que la liste montre, et Z rend l'état précédent", async ({ page }) => {
  // Two of the four were triaged one by one: the list only shows the other two.
  const psexec = api.findings.filter((f) => f.rule_title.startsWith("PsExec"));
  psexec[0].triage_status = psexec[1].triage_status = "true_positive";
  const statuses = () => psexec.map((f) => f.triage_status);
  await page.goto(FINDINGS);
  await rows(page).filter({ hasText: "PsExec" }).click();
  await expect(current(page)).toContainText("2");
  await detail(page).getByRole("button", { name: "Faux positif" }).click();
  await expect(current(page)).toContainText("Security Eventlog Cleared");
  await expect(page.getByRole("status")).toHaveText("2 détections de « PsExec Service Installation » : Faux positif.");
  expect(api.sent).toEqual([
    {
      method: "POST",
      path: "/findings/triage",
      body: {
        rule: { engine: "hayabusa", rule_title: "PsExec Service Installation", severity: "high", collection_id: 0, case_id: 1, filter: { status: ["new"] } },
        status: "false_positive",
      },
    },
  ]);
  expect(statuses()).toEqual(["true_positive", "true_positive", "false_positive", "false_positive"]);
  await page.keyboard.press("z");
  await expect(page.getByRole("status")).toHaveText("Annulé : 2 détections ont retrouvé leur tri.");
  await expect(current(page)).toContainText("PsExec");
  expect(statuses()).toEqual(["true_positive", "true_positive", "new", "new"]);
  expect(api.sent[1]).toEqual({ method: "POST", path: "/findings/triage/undo", body: { undo_id: 1, collection_id: 0, case_id: 1 } });
  // Nothing left to undo.
  await page.keyboard.press("z");
  expect(api.sent).toHaveLength(2);
});

test("trier une seule occurrence ne touche pas les autres", async ({ page }) => {
  await page.goto(FINDINGS);
  await detail(page).locator(".occurrences button").nth(1).click();
  await detail(page).getByRole("button", { name: "Cette détection" }).click();
  await detail(page).getByLabel("Commentaire").fill("Fichier déposé par l'attaquant");
  // Typing j, k or v in a comment must neither move the list nor triage.
  await detail(page).getByLabel("Commentaire").press("j");
  await detail(page).getByLabel("Commentaire").press("v");
  await expect(current(page)).toContainText("Web shell");
  expect(api.sent).toEqual([]);
  await detail(page).getByRole("button", { name: "Enregistrer" }).click();
  await expect(page.getByRole("status")).toHaveText("1 détection de « Web shell ASPX créé sous inetpub » : commentaire enregistré.");
  expect(api.sent[0].body).toEqual({ finding_ids: [2], collection_id: 0, case_id: 1, note: "Fichier déposé par l'attaquantjv" });
  // A comment leaves the finding where it is: the same one is still open.
  await expect(detail(page).locator(".occurrences button")).toHaveCount(2);
  await expect(detail(page).getByLabel("Commentaire")).toHaveValue("Fichier déposé par l'attaquantjv");
  await detail(page).getByRole("button", { name: "Vrai positif" }).click();
  await expect(detail(page).locator(".occurrences button")).toHaveCount(1);
  expect(api.sent[1].body).toEqual({ finding_ids: [2], collection_id: 0, case_id: 1, status: "true_positive" });
  expect(api.findings[0].triage_status).toBe("new");
});

test("V, F, B et E trient la ligne courante et passent à la suivante", async ({ page }) => {
  await page.goto(FINDINGS);
  await expect(current(page)).toContainText("Web shell");
  await page.keyboard.press("v");
  await expect(current(page)).toContainText("Shadow Copies");
  await expect(rows(page)).toHaveCount(15);
  await page.keyboard.press("F");
  await expect(current(page)).toContainText("LSASS");
  await expect(page.getByRole("status")).toHaveText("3 détections de « Shadow Copies Deletion Using Operating Systems Utilities » : Faux positif.");
  // Where the row stays, the cursor moves on by itself.
  await page.getByRole("button", { name: /^Toutes/ }).click();
  await expect(rows(page)).toHaveCount(17);
  await page.keyboard.press("b");
  await expect(current(page)).toContainText("Shadow Copies");
  await page.keyboard.press("e");
  await expect(current(page)).toContainText("LSASS");
  expect(api.sent.map((x) => [x.body.rule.rule_title.split(" ")[0], x.body.status, x.body.rule.filter.status[0]])).toEqual([
    ["Web", "true_positive", "new"],
    ["Shadow", "false_positive", "new"],
    ["Web", "benign", "all"],
    ["Shadow", "in_progress", "all"],
  ]);
  // Each Z takes one step back, the last change first.
  await page.keyboard.press("z");
  await expect(page.getByRole("status")).toHaveText("Annulé : 3 détections ont retrouvé leur tri.");
  expect(api.findings.find((f) => f.rule_title.startsWith("Shadow"))!.triage_status).toBe("false_positive");
  await page.keyboard.press("z");
  await expect(page.getByRole("status")).toHaveText("Annulé : 2 détections ont retrouvé leur tri.");
  expect(api.findings[0].triage_status).toBe("true_positive");
});

test("J puis V sans attendre : la règle à une seule occurrence est triée avant que sa preuve soit chargée", async ({ page }) => {
  api.delay = (u) => (u.searchParams.get("rule")?.startsWith("LSASS") ? 800 : 0);
  await page.goto(FINDINGS);
  await expect(current(page)).toContainText("Web shell");
  await page.keyboard.press("j");
  await page.keyboard.press("j");
  await page.keyboard.press("v");
  await expect(page.getByRole("status")).toHaveText("1 détection de « LSASS Process Memory Access via Comsvcs » : Vrai positif.");
  expect(api.findings.find((f) => f.rule_title.startsWith("LSASS"))!.triage_status).toBe("true_positive");
  await page.keyboard.press("z");
  await expect(page.getByRole("status")).toHaveText("Annulé : 1 détection a retrouvé son tri.");
  await expect(current(page)).toContainText("LSASS");
});

test("X sélectionne des règles : le tri s'applique à toutes, et s'annule d'un coup", async ({ page }) => {
  await page.goto(FINDINGS);
  await expect(rows(page)).toHaveCount(16);
  await page.keyboard.press("x");
  await page.keyboard.press("j");
  await page.keyboard.press("x");
  await expect(rows(page).and(page.locator("[aria-selected=true]"))).toHaveCount(2);
  await expect(page.getByRole("group", { name: "Trier la sélection" })).toContainText("2 règles sélectionnées, 5 détections");
  await expect(detail(page)).toContainText("S'applique à la sélection");
  await page.keyboard.press("b");
  await expect(rows(page)).toHaveCount(14);
  await expect(page.getByRole("status")).toHaveText("5 détections de 2 règles : Bénin.");
  expect(api.sent.map((x) => x.body.rule.rule_title.split(" ")[0])).toEqual(["Web", "Shadow"]);
  await page.getByRole("button", { name: "Annuler" }).click();
  await expect(rows(page)).toHaveCount(16);
  await expect(page.getByRole("status")).toHaveText("Annulé : 5 détections ont retrouvé leur tri.");
  expect(api.sent.slice(2).map((x) => [x.path, x.body.undo_id])).toEqual([
    ["/findings/triage/undo", 2],
    ["/findings/triage/undo", 1],
  ]);
});

test("Z marche aussi quand le tri a vidé la liste", async ({ page }) => {
  await page.goto(`${FINDINGS}&q=psexe`);
  await expect(rows(page)).toHaveCount(1);
  await page.keyboard.press("v");
  await expect(page.getByRole("heading", { name: "Rien pour ces filtres" })).toBeVisible();
  await page.keyboard.press("z");
  await expect(rows(page)).toHaveCount(1);
  // The text searched went with the triage: only what the list showed was changed.
  expect(api.sent[0].body.rule.filter).toEqual({ status: ["new"], q: "psexe" });
});

test("A attribue, M masque", async ({ page }) => {
  await page.goto(FINDINGS);
  await expect(current(page)).toContainText("Web shell");
  await page.keyboard.press("a");
  const menu = page.getByRole("menu", { name: "Attribuer à un analyste" });
  await expect(menu).toBeVisible();
  // J and K belong to the menu while it is open.
  await page.keyboard.press("j");
  await expect(current(page)).toContainText("Web shell");
  await menu.getByRole("menuitem", { name: "l.nguyen" }).click();
  await expect(page.getByRole("status")).toHaveText("2 détections de « Web shell ASPX créé sous inetpub » : attribuée à l.nguyen.");
  expect(api.sent[0].body.assignee_id).toBe(2);
  await expect(current(page)).toContainText("Web shell");
  await page.keyboard.press("m");
  await expect(page.getByRole("dialog", { name: "Masquer une règle bruyante" })).toBeVisible();
});

test("un lecteur ne trie pas, ni au clavier ni à la souris", async ({ page }) => {
  api = await mockApi(page, "viewer");
  await page.goto(FINDINGS);
  await expect(rows(page)).toHaveCount(16);
  for (const k of ["v", "f", "x", "a", "m", "z"]) await page.keyboard.press(k);
  await page.keyboard.press("j");
  await expect(current(page)).toContainText("Shadow Copies");
  expect(api.sent).toEqual([]);
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await expect(detail(page).getByRole("button", { name: "Vrai positif" })).toHaveCount(0);
  await expect(list(page).getByRole("checkbox")).toHaveCount(0);
});

test("une par une : sélection au clavier et tri groupé", async ({ page }) => {
  await page.goto(`${FINDINGS}&view=list&rule=PsExec+Service+Installation&st=new`);
  await expect(rows(page)).toHaveCount(4);
  await page.keyboard.press("x");
  await page.keyboard.press("j");
  await page.keyboard.press("x");
  await expect(rows(page).and(page.locator("[aria-selected=true]"))).toHaveCount(2);
  await page.getByRole("group", { name: "Trier la sélection" }).getByRole("button", { name: "Bénin" }).click();
  await expect(rows(page)).toHaveCount(2);
  expect(api.sent[0].body.finding_ids).toHaveLength(2);
  await page.keyboard.press("z");
  await expect(rows(page)).toHaveCount(4);
  await page.getByRole("button", { name: "Retirer le filtre de règle" }).click();
  await expect(page.getByRole("navigation", { name: "Pagination" })).toContainText("sur 581");
});

test("un lien vers une règle l'ouvre, quel que soit son statut", async ({ page }) => {
  await page.goto("/cases/1?tab=findings&rule=External+Remote+RDP+Logon+from+Public+IP");
  await expect(rows(page)).toHaveCount(17);
  await expect(current(page)).toContainText("External Remote RDP");
  await expect(detail(page)).toContainText("198.51.100.23");
  await page.goto("/cases/1?tab=findings&rule=Inconnue");
  await expect(page.getByRole("status")).toHaveText("Règle « Inconnue » introuvable avec ces filtres.");
});

test("masquer une règle passe par un dialogue et ne supprime rien", async ({ page }) => {
  await page.goto(FINDINGS);
  await page.getByRole("button", { name: "Actions de la règle" }).click();
  await page.keyboard.press("Enter");
  const dialog = page.getByRole("dialog", { name: "Masquer une règle bruyante" });
  await expect(dialog).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(dialog).toBeHidden();
  await page.getByRole("button", { name: "Actions de la règle" }).click();
  await page.getByRole("menuitem", { name: "Masquer cette règle…" }).click();
  await dialog.getByLabel("Raison").fill("test interne");
  await dialog.getByRole("button", { name: "Masquer la règle" }).click();
  await expect(rows(page)).toHaveCount(15);
  await expect(page.getByRole("button", { name: "Règles masquées (1)" })).toBeVisible();
  expect(api.sent.map((s) => `${s.method} ${s.path}`)).toEqual(["POST /suppressions"]);
  // Masking is undone like a triage.
  await page.keyboard.press("z");
  await expect(rows(page)).toHaveCount(16);
  await expect(page.getByRole("status")).toHaveText("Annulé : la règle « Web shell ASPX créé sous inetpub » n'est plus masquée.");
  await expect(page.getByRole("button", { name: "Règles masquées (0)" })).toBeVisible();
});

test("états vide et erreur", async ({ page }) => {
  await page.goto("/cases/2?tab=findings");
  await expect(page.getByRole("heading", { name: "Rien à traiter" })).toBeVisible();
  api.fail = (u) => u.pathname.endsWith("/summary");
  await page.goto(FINDINGS);
  await expect(list(page)).toContainText("base de données indisponible");
  api.fail = () => false;
  await page.getByRole("button", { name: "Réessayer" }).click();
  await expect(rows(page)).toHaveCount(16);
});

test("une collecte montre ses détections avec la même vue", async ({ page }) => {
  await page.goto("/");
  await page.getByRole("link", { name: "PsExec Service Installation" }).click();
  await expect(current(page)).toContainText("PsExec Service Installation");
  await detail(page).getByRole("button", { name: "Toute la règle" }).click();
  await detail(page).getByRole("button", { name: "Bénin" }).click();
  await expect(page.getByRole("status")).toContainText("Bénin");
  expect(api.sent[0].body.rule).toMatchObject({ engine: "hayabusa", rule_title: "PsExec Service Installation", severity: "high", collection_id: 13, case_id: 0 });
  // The sidebar followed into the case of the collection.
  await expect(page.getByRole("link", { name: "Machines et collectes", exact: true })).toHaveAttribute("aria-current", "page");
});
