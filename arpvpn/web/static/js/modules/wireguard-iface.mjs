import {postJSON, prependAlert} from "./utils.mjs";

const ifaceName = $("#name");
const gwIface = $("#gateway");
const onUp = $("#on_up")
const onDown = $("#on_down")
const localRoutesEnabled = $("#local_routes_enabled")
const localRoutesFields = $("#localRoutesFields")
const alertContainer = "alerts";

let oldName = ifaceName.val();
let oldGw = gwIface.val();

function replaceOnUpDownComands(oldVal, newVal) {
    let value = onUp.val();
    value = value.replaceAll(oldVal, newVal);
    onUp.val(value);

    value = onDown.val();
    value = value.replaceAll(oldVal, newVal);
    onDown.val(value);
}

ifaceName.focusout(function () {
    const newName = ifaceName.val();
    if (!newName) return;
    replaceOnUpDownComands(oldName, newName);
    oldName = newName;
});

gwIface.change(function () {
    const newGw = gwIface.val();
    if (!newGw) return;
    replaceOnUpDownComands(oldGw, newGw);
    oldGw = newGw;
});

function updateLocalRoutesVisibility() {
    if (localRoutesEnabled.is(":checked")) {
        localRoutesFields.show();
    } else {
        localRoutesFields.hide();
    }
}

localRoutesEnabled.change(updateLocalRoutesVisibility);
updateLocalRoutesVisibility();

// Route rows. The server still reads the two plain fields (a default gateway
// and one "<subnet>" or "<subnet> via <gateway>" per line), so the rows are
// written back into them. Without JavaScript the plain fields stay visible.
const routeGatewayField = document.getElementById("local_route_gateway");
const routeListField = document.getElementById("local_routes");
const routeRows = document.getElementById("localRouteRows");
const addRouteButton = document.getElementById("addLocalRoute");
const routeRawFields = document.getElementById("localRoutesRaw");

function parseRouteList(text, defaultGateway) {
    const entries = [];
    for (const chunk of String(text || "").split(/[,\r\n]+/)) {
        const parts = chunk.trim().split(/\s+/).filter(Boolean);
        if (!parts.length) continue;
        let gateway = defaultGateway;
        if (parts.length >= 3 && parts[1].toLowerCase() === "via") gateway = parts[2];
        entries.push({subnet: parts[0], gateway: gateway});
    }
    return entries;
}

function routeInput(value, placeholder, label) {
    const input = document.createElement("input");
    input.type = "text";
    input.className = "form-control";
    input.value = value || "";
    input.placeholder = placeholder;
    input.setAttribute("aria-label", label);
    input.autocomplete = "off";
    input.spellcheck = false;
    input.addEventListener("input", writeRouteFields);
    return input;
}

function addRouteRow(subnet, gateway) {
    const row = document.createElement("div");
    row.className = "form-row local-route-row";
    const subnetCol = document.createElement("div");
    subnetCol.className = "col-5 mb-2";
    subnetCol.appendChild(routeInput(subnet, "Subnet, e.g. 10.10.11.0/24", "Route subnet"));
    const gatewayCol = document.createElement("div");
    gatewayCol.className = "col-5 mb-2";
    gatewayCol.appendChild(routeInput(gateway, "Gateway, e.g. 10.10.10.1", "Route gateway"));
    const removeCol = document.createElement("div");
    removeCol.className = "col-2 mb-2";
    const remove = document.createElement("button");
    remove.type = "button";
    remove.className = "btn btn-outline-danger";
    remove.title = "Remove route";
    remove.setAttribute("aria-label", "Remove route");
    const icon = document.createElement("i");
    icon.className = "fas fa-trash";
    remove.appendChild(icon);
    remove.addEventListener("click", function () {
        row.remove();
        if (!routeRows.querySelector(".local-route-row")) addRouteRow("", lastRouteGateway());
        writeRouteFields();
    });
    removeCol.appendChild(remove);
    row.append(subnetCol, gatewayCol, removeCol);
    routeRows.appendChild(row);
    return row;
}

function routeRowValues() {
    return Array.from(routeRows.querySelectorAll(".local-route-row")).map(function (row) {
        const inputs = row.querySelectorAll("input");
        return {subnet: inputs[0].value.trim(), gateway: inputs[1].value.trim()};
    });
}

function lastRouteGateway() {
    const withGateway = routeRowValues().filter(function (entry) { return entry.gateway; });
    return withGateway.length ? withGateway[withGateway.length - 1].gateway : (routeGatewayField.value || "").trim();
}

function writeRouteFields() {
    const entries = routeRowValues().filter(function (entry) { return entry.subnet; });
    const defaultGateway = (entries.find(function (entry) { return entry.gateway; }) || {}).gateway || "";
    routeGatewayField.value = defaultGateway;
    routeListField.value = entries.map(function (entry) {
        return entry.gateway && entry.gateway !== defaultGateway ? entry.subnet + " via " + entry.gateway : entry.subnet;
    }).join("\n");
}

if (routeGatewayField && routeListField && routeRows && addRouteButton) {
    const defaultGateway = (routeGatewayField.value || "").trim();
    const entries = parseRouteList(routeListField.value, defaultGateway);
    if (!entries.length) entries.push({subnet: "", gateway: defaultGateway});
    for (const entry of entries) addRouteRow(entry.subnet, entry.gateway);
    addRouteButton.addEventListener("click", function () {
        const row = addRouteRow("", lastRouteGateway());
        row.querySelector("input").focus();
    });
    const form = routeListField.closest("form");
    if (form) form.addEventListener("submit", writeRouteFields);
    if (routeRawFields) routeRawFields.classList.add("d-none");
    routeRows.classList.remove("d-none");
    addRouteButton.classList.remove("d-none");
}

const privateKeyField = document.getElementById("private_key");
const togglePrivateKeyButton = document.getElementById("togglePrivateKey");
if (privateKeyField && togglePrivateKeyButton) {
    privateKeyField.setAttribute("type", "password");
    togglePrivateKeyButton.addEventListener("click", function () {
        const icon = document.getElementById("togglePrivateKeyIcon")
        const field = document.getElementById("private_key");
        const type = field.getAttribute("type") === "password" ? "text" : "password";
        field.setAttribute("type", type);
        if (type === "password") {
            icon.classList.add("fa-eye-slash");
            icon.classList.remove("fa-eye");
        }
        else {
            icon.classList.add("fa-eye");
            icon.classList.remove("fa-eye-slash");
        }
    }, false);
}

const removeIfaceBtn = $(".removeIfaceBtn");
removeItem(removeIfaceBtn, "interface", function () {
    location.replace("/wireguard");
});

const removePeerBtn = $(".removePeerBtn");
removeItem(removePeerBtn, "peer", function () {
    location.reload();
});

function removeItem(removeBtn, itemType, onSuccess) {
    removeBtn.click(function (e) {
        const item = e.target.id.split("-")[1];
        const url = "/wireguard/"+itemType+"s/"+item;
        const alertType = "danger";
        $.ajax({
            type: "delete",
            url: url,
            success: onSuccess,
            error: function(resp) {
                prependAlert(alertContainer, "<strong>Oops, something went wrong</strong>: " + resp["responseText"],
                    alertType);
                $("#removeModal").modal("toggle");
            },
        });
    });
}

const startOrStopIfaceBtn = $(".startOrStopIfaceBtn");
startOrStopIfaceBtn.click(function (e) {
    const button = e.target;
    const iface = button.value;
    const action = button.innerText;

    const url = `/wireguard/interfaces/${iface}/${action}`;
    const alertType = "danger";
    const loadFeedback = "wgIface-" + iface + "-loading"

    postJSON(url, alertContainer, alertType, loadFeedback);
});
