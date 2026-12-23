import { expect, Page, test } from "@playwright/test";
import { Mock, mockApi } from "./mock";

const TIMELINE = "/cases/1?tab=timeline";
const IP = "203.0.113.47";
const list = (p: Page) => p.getByRole("listbox", { name: "Événements" });
const rows = (p: Page) => list(p).getByRole("option");
const current = (p: Page) => p.locator(".tl-row.current");
const detail = (p: Page) => p.getByRole("region", { name: "Détail de l'événement" });
const status = (p: Page) => p.locator(".timeline .pane-foot [role=status]");
const range = (p: Page) => p.getByRole("navigation", { name: "Pagination" });

let api: Mock;
test.beforeEach(async ({ page }) => {
  api = await mockApi(page);
});
test.afterEach(async ({ page }) => {
  // Panels scroll, the page never does.
  expect(await page.evaluate(() => document.documentElement.scrollHeight - innerHeight)).toBeLessThanOrEqual(0);
});

test("des lignes denses, un titre par jour, et le détail à côté", async ({ page }) => {
  await page.goto(TIMELINE);
  await expect(rows(page)).toHaveCount(200);
  for (const r of (await rows(page).all()).slice(0, 12)) expect((await r.boundingBox())!.height).toBe(25);
  await expect(list(page).locator(".f-group").first()).toHaveText("3 décembre 2026UTC");
  await expect(rows(page).first()).toContainText("20:00:00");
  await expect(rows(page).first()).toContainText("SRV-IIS01");
  await expect(status(page)).toContainText("11 385 événements");
  await expect(status(page)).toContainText("Les 10 000 premiers se parcourent");
  await expect(range(page)).toContainText("1–200 sur plus de 10 000");
  // The detail shows the fields of the current event, and follows the cursor.
  await expect(detail(page)).toContainText("2026-12-03 20:00:00.500 UTC");
  await expect(detail(page)).toContainText("IpAddress");
  await page.keyboard.press("j");
  await page.keyboard.press("ArrowDown");
  await page.keyboard.press("k");
  await expect(current(page)).toContainText("20:00:05");
  await expect(list(page)).toHaveAttribute("aria-activedescendant", (await current(page).getAttribute("id"))!);
  await expect(detail(page)).toContainText("tmp1.dat");
  // I folds the detail away, and the choice is kept.
  await page.keyboard.press("i");
  await expect(detail(page)).toHaveCount(0);
  await page.reload();
  await expect(rows(page)).toHaveCount(200);
  await expect(detail(page)).toHaveCount(0);
  await page.keyboard.press("i");
  await expect(detail(page)).toBeVisible();
});

test("surligner garde ce qui entoure, et N va d'une occurrence à l'autre, page après page", async ({ page }) => {
  await page.goto(`${TIMELINE}&q=${IP}`);
  // Arriving with a text opens where it first appears, not at the start of the case.
  await expect(current(page)).toContainText("POST /intranet/uploads/img_0412.aspx 200");
  await expect(current(page).locator("mark")).toHaveText(IP);
  await expect(rows(page)).toHaveCount(200);
  await expect(range(page)).toContainText("601–800");
  await expect(page.locator(".timeline .search")).toContainText("5");
  await expect(status(page)).toContainText(`5 avec « ${IP} »`);
  // The silence before this page is told although its first event is on the previous one.
  await expect(list(page).locator(".tl-gap").first()).toHaveText("50 min sans événement");

  await page.keyboard.press("n");
  await expect(current(page)).toContainText("whoami");
  await expect(range(page)).toContainText("801–1 000");
  await page.keyboard.press("n");
  await expect(current(page)).toContainText("powershell.exe");
  await page.keyboard.press("Shift+N");
  await expect(current(page)).toContainText("whoami");
  await page.keyboard.press("n");
  await expect(current(page)).toContainText("powershell.exe");
  await page.keyboard.press("n");
  await expect(current(page)).toContainText("sshd");
  await expect(range(page)).toContainText("9 001–9 200");

  // The next one is further than the merged timeline can be paged: the period shrinks around it.
  await page.keyboard.press("n");
  await expect(current(page)).toContainText("rclone.exe");
  await expect(status(page)).toContainText("Période resserrée");
  await expect(page).toHaveURL(/from=2026-12-04T02%3A25%3A00/);
  await expect(page.getByLabel("Début de la période (UTC)")).toHaveValue("2026-12-04T02:25");
  await page.keyboard.press("n");
  await expect(status(page)).toHaveText("Aucune occurrence plus loin dans cette période.");
  await page.keyboard.press("Shift+N");
  await expect(status(page)).toHaveText("Aucune occurrence avant dans cette période.");
  await expect(current(page)).toContainText("rclone.exe");
});

test("une occurrence éloignée est atteinte même quand l'écran se redessine lentement", async ({ page }) => {
  await page.goto(`${TIMELINE}&q=${IP}`);
  await expect(current(page)).toContainText("POST /intranet");
  for (const next of ["whoami", "powershell.exe", "sshd"]) {
    await page.keyboard.press("n");
    await expect(current(page)).toContainText(next);
  }
  // The period is in the address and the page is not: a slow render shows one changed before the
  // other, and the events loaded in between are not those of the occurrence.
  const cdp = await page.context().newCDPSession(page);
  await cdp.send("Emulation.setCPUThrottlingRate", { rate: 8 });
  await page.keyboard.press("n");
  await expect(current(page)).toContainText("rclone.exe", { timeout: 15_000 });
  await expect(status(page)).toContainText("Période resserrée");
  await cdp.send("Emulation.setCPUThrottlingRate", { rate: 1 });
});

test("filtrer ne garde que les occurrences ; revenir à surligner montre ce qui entoure celle où l'on est", async ({ page }) => {
  await page.goto(`${TIMELINE}&q=${IP}`);
  await expect(current(page)).toContainText("POST /intranet");
  await page.getByRole("button", { name: "Filtrer", exact: true }).click();
  await expect(page).toHaveURL(/mode=filter/);
  await expect(rows(page)).toHaveCount(5);
  await expect(list(page).locator(".tl-gap").first()).toHaveText("4 h 17 sans événement pour ces filtres");
  await expect(list(page).locator(".f-group")).toHaveCount(2);
  await page.keyboard.press("n");
  await page.keyboard.press("n");
  await expect(current(page)).toContainText("powershell.exe");
  await page.reload();
  await expect(rows(page)).toHaveCount(5);

  await page.keyboard.press("j");
  await page.keyboard.press("j");
  await page.getByRole("button", { name: "Surligner", exact: true }).click();
  await expect(rows(page)).toHaveCount(200);
  await expect(current(page)).toContainText("powershell.exe");
  await expect(range(page)).toContainText("1 201–1 400");
  await expect(page).not.toHaveURL(/mode=/);
});

test("/ cherche depuis le clavier, et une recherche sans résultat le dit", async ({ page }) => {
  await page.goto(TIMELINE);
  await expect(rows(page)).toHaveCount(200);
  await page.keyboard.press("/");
  await page.keyboard.type("sshd");
  await page.keyboard.press("Enter");
  await expect(page).toHaveURL(/q=sshd/);
  await expect(current(page)).toContainText("session ouverte pour root");
  await expect(current(page).locator("mark")).toHaveText("sshd");
  // Keys go to the list again once the search is sent.
  await page.keyboard.press("j");
  await expect(current(page)).not.toContainText("sshd");

  await page.keyboard.press("/");
  await page.keyboard.type("introuvable.example");
  await page.keyboard.press("Enter");
  await expect(status(page)).toHaveText("Aucun événement de cette période ne contient « introuvable.example » dans son message.");
  await expect(rows(page)).toHaveCount(200);
  await page.getByRole("button", { name: "Filtrer", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Aucun événement pour ces filtres" })).toBeVisible();
  await page.getByRole("button", { name: "Effacer les filtres" }).first().click();
  await expect(rows(page)).toHaveCount(200);
  await expect(page).not.toHaveURL(/q=|mode=/);
});

test("machine, artefact et période sont dans l'adresse et se cumulent", async ({ page }) => {
  await page.goto(TIMELINE);
  await page.getByLabel("Machine", { exact: true }).selectOption({ label: "SRV-IIS01" });
  await page.getByLabel("Artefact", { exact: true }).selectOption("IIS W3SVC1");
  await expect(rows(page)).toHaveCount(2);
  await expect(page).toHaveURL(/host=11.*art=IIS/);
  await page.getByLabel("Début de la période (UTC)").fill("2026-12-03T21:45");
  await expect(rows(page)).toHaveCount(1);
  await expect(rows(page)).toContainText("whoami");
  await page.reload();
  await expect(rows(page)).toHaveCount(1);
  await expect(page.getByLabel("Artefact", { exact: true })).toHaveValue("IIS W3SVC1");
  await page.getByRole("button", { name: "Effacer les filtres" }).click();
  await expect(rows(page)).toHaveCount(200);

  // Events without a date are left out unless asked for; they come last.
  await page.getByLabel("Artefact", { exact: true }).selectOption("Autoruns");
  await expect(page.getByRole("heading", { name: "Aucun événement pour ces filtres" })).toBeVisible();
  await page.getByRole("button", { name: "Affichage de la timeline" }).click();
  await page.getByRole("menuitemradio", { name: "Événements sans date aussi" }).click();
  await expect(rows(page)).toHaveCount(1);
  await expect(list(page).locator(".f-group")).toHaveText("Sans date");
  await expect(detail(page)).toContainText("Sans date");
});

test("une valeur se pivote, se surligne, s'ajoute aux IOC et se copie", async ({ page }) => {
  await page.goto(`${TIMELINE}&q=${IP}`);
  await expect(detail(page)).toContainText("cs_uri_stem");
  await detail(page).getByRole("button", { name: IP, exact: true }).click();
  const menu = page.getByRole("menu");
  await expect(menu.getByRole("menuitem")).toHaveText(["Pivoter dans le dossier", "Surligner dans la timeline", "Ajouter aux IOC du dossier", "Copier"]);
  await menu.getByRole("menuitem", { name: "Ajouter aux IOC du dossier" }).click();
  await expect(status(page)).toContainText(`Ajouté aux IOC du dossier (IP) : ${IP}`);
  expect(api.sent.at(-1)).toEqual({ method: "POST", path: "/iocs", body: { case_id: 1, value: IP } });

  // Highlighting another value keeps the place: the event read is still the current one.
  await detail(page).getByRole("button", { name: "/intranet/uploads/img_0412.aspx", exact: true }).click();
  await menu.getByRole("menuitem", { name: "Surligner dans la timeline" }).click();
  await expect(page).toHaveURL(/q=%2Fintranet%2Fuploads%2Fimg_0412.aspx/);
  await expect(current(page)).toContainText("POST /intranet/uploads/img_0412.aspx 200");
  await expect(current(page).locator("mark")).toHaveText("/intranet/uploads/img_0412.aspx");
  await expect(range(page)).toContainText("601–800");

  await detail(page).getByRole("button", { name: IP, exact: true }).click();
  await menu.getByRole("menuitem", { name: "Pivoter dans le dossier" }).click();
  await expect(page).toHaveURL(/tab=pivot&q=203\.0\.113\.47/);
});

test("un lecteur lit les valeurs sans pouvoir en faire des IOC", async ({ page }) => {
  api = await mockApi(page, "viewer");
  await page.goto(`${TIMELINE}&q=${IP}`);
  await detail(page).getByRole("button", { name: IP, exact: true }).click();
  await expect(page.getByRole("menu").getByRole("menuitem")).toHaveText(["Pivoter dans le dossier", "Surligner dans la timeline", "Copier"]);
});

test("T ouvre la timeline autour d'une détection, P pivote sur sa cible", async ({ page }) => {
  await page.goto("/cases/1?tab=findings");
  const finding = page.getByRole("region", { name: "Détail de la détection" });
  await expect(finding).toContainText("img_0412.aspx");
  for (let i = 0; i < 3; i++) await page.keyboard.press("j");
  await expect(finding).toContainText("203.0.113.47:443");
  await expect(finding.getByRole("link", { name: "Timeline autour" })).toBeVisible();
  await page.keyboard.press("t");
  await expect(page).toHaveURL(/tab=timeline&host=11&from=2026-12-03T21:14:03&to=2026-12-03T22:14:03&at=/);
  await expect(current(page)).toContainText("POST /intranet/uploads/img_0412.aspx 200");
  await expect(page.getByLabel("Machine", { exact: true })).toHaveValue("11");
  await expect(rows(page).first()).toContainText("21:40:00");
  // Reloading comes back to the same event.
  await page.reload();
  await expect(current(page)).toContainText("POST /intranet/uploads/img_0412.aspx 200");

  await page.goBack();
  await expect(finding).toContainText("203.0.113.47:443");
  await page.keyboard.press("p");
  await expect(page).toHaveURL(/tab=pivot&q=203\.0\.113\.47%3A443/);
});

test("la valeur d'une détection ouvre le même menu", async ({ page }) => {
  await page.goto("/cases/1?tab=findings");
  const finding = page.getByRole("region", { name: "Détail de la détection" });
  await finding.getByRole("button", { name: "MORVAN\\support_2", exact: true }).click();
  await page.getByRole("menu").getByRole("menuitem", { name: "Surligner dans la timeline" }).click();
  await expect(page).toHaveURL(/tab=timeline&q=MORVAN%5Csupport_2/);
  await expect(status(page)).toHaveText("Aucun événement de cette période ne contient « MORVAN\\support_2 » dans son message.");
});

test("une collecte a la même timeline, sans colonne machine", async ({ page }) => {
  await page.goto("/collections/11?tab=timeline");
  await expect(rows(page)).toHaveCount(200);
  await expect(page.locator(".tl-cols")).not.toContainText("Machine");
  await expect(page.getByLabel("Machine", { exact: true })).toHaveCount(0);
  await expect(rows(page).first()).not.toContainText("SRV-IIS01");
  await page.keyboard.press("/");
  await page.keyboard.type(IP);
  await page.keyboard.press("Enter");
  await expect(current(page)).toContainText("POST /intranet/uploads/img_0412.aspx 200");
  await expect(page.locator(".timeline .search")).toContainText("3");
  await page.keyboard.press("n");
  await expect(current(page)).toContainText("whoami");
  await page.keyboard.press("n");
  await expect(current(page)).toContainText("powershell.exe");
  await page.keyboard.press("n");
  await expect(status(page)).toHaveText("Aucune occurrence plus loin dans cette période.");
});

test("erreur de chargement, puis nouvelle tentative", async ({ page }) => {
  api.fail = (u) => u.pathname.endsWith("/timeline");
  await page.goto(TIMELINE);
  await expect(page.getByRole("heading", { name: "La timeline n'a pas pu être chargée" })).toBeVisible();
  api.fail = () => false;
  await page.getByRole("button", { name: "Réessayer" }).click();
  await expect(rows(page)).toHaveCount(200);
});

test("écran étroit : le détail couvre la liste et se referme", async ({ page }) => {
  await page.setViewportSize({ width: 760, height: 800 });
  await page.goto(TIMELINE);
  await expect(rows(page)).toHaveCount(200);
  await expect(detail(page)).toBeHidden();
  await rows(page).nth(2).click();
  await expect(detail(page)).toBeVisible();
  await expect(detail(page)).toContainText("20:00:10");
  await detail(page).getByRole("button", { name: "Revenir à la liste" }).click();
  await expect(detail(page)).toBeHidden();
});
