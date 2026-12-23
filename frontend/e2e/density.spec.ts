import { expect, Page, test } from "@playwright/test";
import { Mock, mockApi } from "./mock";

const TIMELINE = "/cases/1?tab=timeline";
const lanes = (p: Page) => p.getByRole("group", { name: "Activité par machine sur la période" });
const lane = (p: Page) => lanes(p).locator(".lane");
const plot = (p: Page) => p.locator(".lanes-plot");
const rows = (p: Page) => p.getByRole("listbox", { name: "Événements" }).getByRole("option");
const current = (p: Page) => p.locator(".tl-row.current");
const param = (p: Page, k: string) => new URL(p.url()).searchParams.get(k);

let api: Mock;
test.beforeEach(async ({ page }) => {
  api = await mockApi(page);
});
test.afterEach(async ({ page }) => {
  // Panels scroll, the page never does.
  expect(await page.evaluate(() => document.documentElement.scrollHeight - innerHeight)).toBeLessThanOrEqual(0);
});

/** Opens the timeline and gives the period its tracks cover, with where a share of it falls on screen. */
async function open(page: Page, url = TIMELINE) {
  const answer = page.waitForResponse((r) => r.url().includes("/timeline/density"));
  await page.goto(url);
  const d = await (await answer).json();
  await expect(lane(page).first().locator("rect.bar").first()).toBeAttached();
  const box = (await plot(page).boundingBox())!;
  const [lo, hi] = [Date.parse(d.from), Date.parse(d.to)];
  return { lo, hi, box, x: (share: number) => box.x + box.width * share, t: (share: number) => lo + (hi - lo) * share, px: (hi - lo) / box.width };
}

test("une piste par machine, les détections graves marquées, le curseur de la liste reporté", async ({ page }) => {
  await open(page);
  await expect(lane(page)).toHaveCount(5);
  await expect(lane(page).getByRole("button")).toHaveText(["SRV-IIS01", "PC-COMPTA-07", "SRV-DC01", "SRV-FIC02", "web-prod-02.ateliers-morvan.example"]);
  for (const l of await lane(page).all()) expect((await l.boundingBox())!.height).toBe(24);
  // The web shell on the IIS server is critical; the lone SSH session leaves one bar.
  await expect(lane(page).first().locator("rect.crit")).not.toHaveCount(0);
  await expect(lane(page).nth(4).locator("rect.bar")).toHaveCount(1);
  await expect(lane(page).first().getByRole("button")).toHaveAttribute("title", /SRV-IIS01 : [\d\s]+ événements sur la période/);
  await expect(lanes(page).locator(".lanes-axis")).toContainText("3 déc.");
  await expect(lanes(page).locator(".lanes-axis")).toContainText("4 déc.");

  // The very first events are among the few the tracks leave out at each end: no cursor for them.
  await expect(current(page)).toContainText("20:00:00");
  await expect(lanes(page).locator(".lane-cursor")).toHaveCount(0);
});

test("la piste de la machine porte le curseur de la liste", async ({ page }) => {
  await open(page, `${TIMELINE}&q=203.0.113.47`);
  await expect(current(page)).toContainText("POST /intranet");
  await expect(lanes(page).locator(".lane-cursor")).toHaveCount(1);
  await expect(lane(page).first().locator(".lane-cursor")).toHaveCount(1);
  await page.keyboard.press("j");
  await expect(current(page)).toContainText("SRV-DC01");
  await expect(lane(page).nth(2).locator(".lane-cursor")).toHaveCount(1);
  await expect(lanes(page).locator(".lane-cursor")).toHaveCount(1);
});

test("glisser sur les pistes choisit la période ; élargir et toute l'étendue en reviennent", async ({ page }) => {
  const v = await open(page);
  await page.mouse.move(v.x(0.25), v.box.y + 8);
  await page.mouse.down();
  await page.mouse.move(v.x(0.4), v.box.y + 40, { steps: 3 });
  await expect(page.locator(".lanes-brush")).toBeVisible();
  const next = page.waitForResponse((r) => r.url().includes("/timeline/density") && r.url().includes("from="));
  await page.mouse.move(v.x(0.5), v.box.y + 40);
  await page.mouse.up();
  await expect(page).toHaveURL(/from=.*to=/);
  const [from, to] = [Date.parse(param(page, "from")! + "Z"), Date.parse(param(page, "to")! + "Z")];
  // To the second, and within two pixels of where the pointer was.
  expect(Math.abs(from - v.t(0.25))).toBeLessThan(2 * v.px + 1000);
  expect(Math.abs(to - v.t(0.5))).toBeLessThan(2 * v.px + 1000);
  await expect(page.locator(".lanes-brush")).toHaveCount(0);
  // The tracks now show that period, and the list holds its events only.
  const d = await (await next).json();
  expect(Date.parse(d.from)).toBe(from);
  expect(Date.parse(d.to)).toBe(to);
  const inside = api.events.filter((e) => e.ts && Date.parse(e.ts) >= from && Date.parse(e.ts) <= to).length;
  await expect(page.locator(".timeline .pane-foot [role=status]")).toContainText(`${inside.toLocaleString("fr-FR")} événement`);
  await expect(page.getByLabel("Début de la période (UTC)")).not.toHaveValue("");

  await page.getByRole("button", { name: "Élargir" }).click();
  await expect.poll(() => Date.parse(param(page, "from")! + "Z")).toBe(from - (to - from));
  expect(Date.parse(param(page, "to")! + "Z")).toBe(to + (to - from));
  await page.getByRole("button", { name: "Toute l'étendue" }).click();
  await expect(page).not.toHaveURL(/from=|to=/);
  await expect(page.getByRole("button", { name: "Élargir" })).toHaveCount(0);
});

test("un clic sur une piste mène au premier événement de cet instant", async ({ page }) => {
  const v = await open(page);
  await page.mouse.click(v.x(0.62), v.box.y + 30);
  const first = api.events.find((e) => e.ts && Date.parse(e.ts) >= v.t(0.62) - 2 * v.px)!;
  const around = api.events.filter((e) => e.ts && Math.abs(Date.parse(e.ts) - v.t(0.62)) <= 2 * v.px + 1000).map((e) => e.ts!.slice(11, 19));
  expect(around).toContain(first.ts!.slice(11, 19));
  const shown = (await current(page).locator("span").first().textContent())!;
  await expect.poll(async () => around.includes((await current(page).locator("span").first().textContent())!), { message: `${shown} not around the click` }).toBe(true);
  await expect(page).not.toHaveURL(/from=|to=/);
  // Escape gives up a period being drawn.
  await page.mouse.move(v.x(0.2), v.box.y + 8);
  await page.mouse.down();
  await page.mouse.move(v.x(0.3), v.box.y + 8, { steps: 2 });
  await expect(page.locator(".lanes-brush")).toBeVisible();
  await page.keyboard.press("Escape");
  await page.mouse.up();
  await expect(page.locator(".lanes-brush")).toHaveCount(0);
  await expect(page).not.toHaveURL(/from=|to=/);
});

test("le nom d'une machine ne garde que ses événements", async ({ page }) => {
  await open(page);
  await lane(page).getByRole("button", { name: "SRV-DC01" }).click();
  await expect(page).toHaveURL(/host=13/);
  await expect(page.getByLabel("Machine", { exact: true })).toHaveValue("13");
  await expect(lanes(page).locator(".lane.off")).toHaveCount(4);
  await expect(lane(page).getByRole("button", { name: "SRV-DC01" })).toHaveAttribute("aria-pressed", "true");
  await expect(rows(page).first()).toContainText("SRV-DC01");
  await lane(page).getByRole("button", { name: "SRV-DC01" }).click();
  await expect(page).not.toHaveURL(/host=/);
  await expect(lanes(page).locator(".lane.off")).toHaveCount(0);
});

test("une collecte a sa piste, sans choix de machine", async ({ page }) => {
  await open(page, "/collections/11?tab=timeline");
  await expect(lane(page)).toHaveCount(1);
  await expect(lane(page)).toContainText("Activité");
  await expect(lane(page).getByRole("button")).toHaveCount(0);
  await expect(lane(page).locator("rect.crit")).not.toHaveCount(0);
});

test("les pistes se replient, et le choix est gardé", async ({ page }) => {
  await open(page);
  await page.getByRole("button", { name: "Affichage de la timeline" }).click();
  await page.getByRole("menuitemradio", { name: "Activité par machine" }).click();
  await expect(lanes(page)).toHaveCount(0);
  let asked = 0;
  page.on("request", (r) => r.url().includes("/timeline/density") && asked++);
  await page.reload();
  await expect(rows(page)).toHaveCount(200);
  await expect(lanes(page)).toHaveCount(0);
  expect(asked).toBe(0);
});

test("sans les pistes, la liste reste utilisable", async ({ page }) => {
  api.fail = (u) => u.pathname.endsWith("/density");
  await page.goto(TIMELINE);
  await expect(page.getByRole("alert")).toContainText("L'activité par machine n'a pas pu être calculée");
  await expect(rows(page)).toHaveCount(200);
  api.fail = () => false;
  await page.getByRole("alert").getByRole("button", { name: "Réessayer" }).click();
  await expect(lane(page)).toHaveCount(5);
});
