// Browser-level test for the route rows on the interface pages (OpenProject
// #5294). Runs in CI in a throwaway Node container: see test:js in .gitlab-ci.yml.
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import {JSDOM} from "jsdom";

const SRC = process.env.SRC || "/src";
const moduleSource = fs.readFileSync(path.join(SRC, "arpvpn/web/static/js/modules/wireguard-iface.mjs"), "utf8")
    .replace(/^import .*$/m, "");
const jquerySource = fs.readFileSync(path.join(process.cwd(), "node_modules/jquery/dist/jquery.min.js"), "utf8");

function page(gateway, routes) {
    const dom = new JSDOM(`<!DOCTYPE html><form id="f">
        <input id="name" value="wg0"><select id="gateway"><option value="eth0" selected>eth0</option></select>
        <textarea id="on_up"></textarea><textarea id="on_down"></textarea>
        <input type="checkbox" id="local_routes_enabled" checked>
        <div id="localRoutesFields">
          <div id="localRouteRows" class="d-none"></div>
          <button id="addLocalRoute" type="button" class="d-none">Add route</button>
          <div id="localRoutesRaw">
            <input id="local_route_gateway" name="local_route_gateway">
            <textarea id="local_routes" name="local_routes"></textarea>
          </div>
        </div></form>`, {runScripts: "outside-only"});
    const {window} = dom;
    window.document.getElementById("local_route_gateway").value = gateway;
    window.document.getElementById("local_routes").value = routes;
    window.eval(jquerySource);
    window.eval(moduleSource);
    return window;
}

function rows(window) {
    return Array.from(window.document.querySelectorAll("#localRouteRows .local-route-row")).map(function (row) {
        const inputs = row.querySelectorAll("input");
        return [inputs[0].value, inputs[1].value];
    });
}

function type(window, input, value) {
    input.value = value;
    input.dispatchEvent(new window.Event("input", {bubbles: true}));
}

const fields = (window) => [window.document.getElementById("local_route_gateway").value,
                            window.document.getElementById("local_routes").value];

// Saved routes show as rows, one gateway each; the plain fields are hidden.
let w = page("10.10.10.1", "10.10.11.0/24\n192.168.50.0/24 via 10.10.10.254");
assert.deepEqual(rows(w), [["10.10.11.0/24", "10.10.10.1"], ["192.168.50.0/24", "10.10.10.254"]]);
assert.ok(w.document.getElementById("localRoutesRaw").classList.contains("d-none"));
assert.ok(!w.document.getElementById("localRouteRows").classList.contains("d-none"));
assert.ok(!w.document.getElementById("addLocalRoute").classList.contains("d-none"));

// "Add route" adds a row with the last gateway filled in, and typing writes the fields.
w.document.getElementById("addLocalRoute").click();
assert.deepEqual(rows(w)[2], ["", "10.10.10.254"]);
type(w, w.document.querySelectorAll("#localRouteRows .local-route-row")[2].querySelector("input"), "172.16.0.0/24");
assert.deepEqual(fields(w), ["10.10.10.1", "10.10.11.0/24\n192.168.50.0/24 via 10.10.10.254\n172.16.0.0/24 via 10.10.10.254"]);

// Removing the first route makes the next gateway the default.
w.document.querySelector("#localRouteRows .local-route-row button").click();
assert.deepEqual(fields(w), ["10.10.10.254", "192.168.50.0/24\n172.16.0.0/24"]);

// Removing the last route leaves one empty row to fill in.
for (const button of Array.from(w.document.querySelectorAll("#localRouteRows .local-route-row button"))) button.click();
assert.deepEqual(rows(w), [["", "10.10.10.254"]]);
assert.deepEqual(fields(w), ["", ""]);

// A new interface starts with one empty row; rows without a subnet are not sent.
w = page("", "");
assert.deepEqual(rows(w), [["", ""]]);
const [subnet, gateway] = w.document.querySelectorAll("#localRouteRows .local-route-row input");
type(w, subnet, "10.10.11.0/24");
type(w, gateway, "10.10.10.1");
w.document.getElementById("addLocalRoute").click();
w.document.getElementById("f").dispatchEvent(new w.Event("submit", {cancelable: true}));
assert.deepEqual(fields(w), ["10.10.10.1", "10.10.11.0/24"]);

// Saved text is only ever placed in input values, never parsed as markup.
w = page("10.10.10.1", "<img src=x onerror=alert(1)>");
assert.equal(w.document.querySelectorAll("#localRouteRows img").length, 0);
assert.equal(rows(w)[0][0], "<img");

console.log("Route row tests passed.");
