import { showNotification } from "@mantine/notifications";
import { ImCross } from "react-icons/im";
import { TiTick } from "react-icons/ti"
import { Navigate } from "react-router";
import { ChangePassword, IpInterface, LoginResponse, PasswordSend, ServerResponse, ServerResponseToken, ServerStatusResponse } from "./models";
import { QueryClient, useQuery } from "@tanstack/react-query";
import { io, type Socket } from "socket.io-client";
import { useAuthStore, useSessionStore } from "./store";
import { demoApi, demoSocket } from "./demo";

const IS_DEV = import.meta.env.DEV
// The public demo build (`bun run build:demo`) answers every request from an in-memory
// backend instead of the network. Vite inlines this as a literal, so a normal build drops
// ./demo and its seed data entirely.
const IS_DEMO = import.meta.env.VITE_DEMO === "true"

export const regex_port = "^([1-9]|[1-9][0-9]{1,3}|[1-5][0-9]{4}|6[0-4][0-9]{3}|65[0-4][0-9]{2}|655[0-2][0-9]|6553[0-5])?$"
export const regex_range_port = "^(([1-9]|[1-9][0-9]{1,3}|[1-5][0-9]{4}|6[0-4][0-9]{3}|65[0-4][0-9]{2}|655[0-2][0-9]|6553[0-5])(-([1-9]|[1-9][0-9]{1,3}|[1-5][0-9]{4}|6[0-4][0-9]{3}|65[0-4][0-9]{2}|655[0-2][0-9]|6553[0-5])?)?)?$"

/** Four numbers up to 255, none with a leading zero — which the backend refuses too. */
const isIpv4 = (v: string) =>
    v.split(".").length === 4 && v.split(".").every(n => /^(0|[1-9]\d{0,2})$/.test(n) && Number(n) <= 255)

/** Asked of the browser, whose URL parser knows every spelling of one. */
const isIpv6 = (v: string) => /^[0-9a-f:.]+$/i.test(v) && URL.canParse(`http://[${v}]`)

/**
 * What an operator may type where an address is asked for.
 *
 * One rule, read by the pickers, the badges and every form that validates one, because
 * the backend has exactly one too (`utils.is_interface_name` / `parse_ip_or_int`): an
 * interface name is 1-15 characters of `[a-zA-Z0-9_.:-]` that is not already an address.
 * The order matters — `::1` fits the charset as happily as it fits IPv6, and IPv6 is
 * what it means.
 */
export const isIpAddress = (v: string, { cidr = false } = {}) => {
    const [address, prefix, ...more] = v.trim().split("/")
    const bits = isIpv4(address) ? 32 : isIpv6(address) ? 128 : 0
    if (bits === 0 || more.length > 0) return false
    return prefix === undefined || (cidr && /^\d{1,3}$/.test(prefix) && Number(prefix) <= bits)
}

export const isInterfaceName = (v: string) =>
    !isIpAddress(v, { cidr: true }) && /^[a-zA-Z0-9_.:-]{1,15}$/.test(v.trim())

/**
 * Either of them: what a service address accepts, and what the picker offers.
 *
 * A range is an address here too — `10.0.0.0/24:8080` is in the documented set and the
 * backend parses it — except where one address is the whole point, which is the layer
 * that hands traffic to a proxy of the operator's own.
 */
export const isAddressOrInterface = (v: string, { cidr = true } = {}) =>
    isIpAddress(v, { cidr }) || isInterfaceName(v)

/**
 * An address as the operator typed it.
 *
 * The backend parses what it is given and stores it back with a prefix, so `127.0.0.1`
 * comes out of the database as `127.0.0.1/32` — the same address, spelled in a way
 * nobody types and that reads like a range on a row beside real ones. A host-length
 * prefix is dropped for display; a prefix that actually covers more than one address is
 * left exactly as it is, because there it is the whole point.
 */
export const bareAddress = (v: string) => {
    const [addr, prefix] = v.split("/")
    if (prefix === undefined) return v
    return (addr.includes(":") ? prefix === "128" : prefix === "32") ? addr : v
}

// Where `bun run dev` looks for the backend. Overridable because the backend needs
// Linux and NET_ADMIN, so it is often not on the same machine as the dev server.
export const DEV_IP_BACKEND = import.meta.env.VITE_BACKEND ?? "127.0.0.1:4444"

const SOCKET_OPTIONS = {
    path: "/sock/socket.io",
    transports: ["websocket"],
    // Connected by App, once it knows which session to connect with.
    autoConnect: false,
}

// demoSocket implements the handful of members the app uses; the cast keeps every
// call site typed against the real client.
export const socketio: Socket = IS_DEMO ? (demoSocket as unknown as Socket)
    : IS_DEV ? io(`ws://${DEV_IP_BACKEND}`, SOCKET_OPTIONS)
    : io(SOCKET_OPTIONS)

export const queryClient = new QueryClient({ defaultOptions: { queries: {
    staleTime: Infinity
} }})

/** What went wrong, in words: requests are rejected with a string, everything else throws an Error. */
export const getErrorMessage = (e: any): string =>
    typeof e === "string" ? e : e?.message || "Unknown error"

/** The reason in an error answer, wherever this endpoint or FastAPI's validation put it. */
const errorIn = (body: any): string | undefined => {
    const detail = Array.isArray(body?.detail) ? body.detail[0]?.msg : body?.detail
    return body?.status || detail || body?.error
}

/** One request to the backend. Rejects with a sentence, never with a response. */
async function genericapi(method: string, path: string, data: any = undefined, is_form: boolean = false): Promise<any> {
    if (IS_DEMO) return await demoApi(method, path, data)
    const token = useAuthStore.getState().getAccessToken()
    const res = await fetch(`${IS_DEV ? `http://${DEV_IP_BACKEND}` : ""}/api/${path}`, {
        method,
        credentials: "same-origin",
        cache: "no-cache",
        headers: {
            ...(data ? { "Content-Type": is_form ? "application/x-www-form-urlencoded" : "application/json" } : {}),
            // Omitted rather than sent as the string "null": an unauthenticated app was
            // otherwise offering a credential on every request, which is a 401 the server
            // had to be asked for and the client had to recover from.
            ...(token ? { "Authorization": `Bearer ${token}` } : {}),
        },
        body: data ? (is_form ? new URLSearchParams(data).toString() : JSON.stringify(data)) : undefined,
    })
    if (res.status === 401) {
        // Drop the token and let the app re-render from it. Reloading the document
        // here is what made a password screen appear "sometimes on refresh": a token
        // left over from a database that has since been recreated 401s on the first
        // query, the page reloads itself, and what comes back is whatever screen the
        // server's status calls for — "choose a password", if none is set. The app
        // already asks /api/status again when the token changes; that is the same
        // recovery without throwing away the page the operator was looking at.
        //
        // Only the token this was sent with: a request that left before the password was
        // changed is answered after it, and took the new session down with the old one.
        if (useAuthStore.getState().getAccessToken() === token) useAuthStore.getState().clearAccessToken()
        throw "Session expired"
    }
    if (res.status === 406) return { status: "Wrong Password" }
    if (!res.ok) {
        // HTTP/2 has no status text, so the number is what is always there.
        const body = await res.json().catch(() => null)
        throw errorIn(body) || res.statusText || `The backend answered ${res.status}`
    }
    const text = await res.text()
    // text/plain bodies (a filter's Python source) stay strings: a source file that
    // happens to be valid JSON must not be parsed into a number/array/object
    if ((res.headers.get("content-type") ?? "").startsWith("text/plain")) return text
    try {
        return JSON.parse(text)
    } catch {
        return text
    }
}

export async function getapi(path:string):Promise<any>{
    return await genericapi("GET",path)
}

export async function postapi(path:string,data:any=undefined,is_form:boolean=false):Promise<any>{
    return await genericapi("POST",path,data,is_form)
}

export async function deleteapi(path:string):Promise<any>{
    return await genericapi("DELETE",path)
}

export async function putapi(path:string,data:any):Promise<any>{
    return await genericapi("PUT",path,data)
}

export function getMainPath(){
    const paths = window.location.pathname.split("/")
    if (paths.length > 1) return paths[1]
    return ""
}

/**
 * The top-level pages that exist. The last one visited is remembered for the tab and sent
 * back to on "/" — so it has to be one of these: a tab open across the upgrade that folded
 * `nfregex`, `nfproxy`, `porthijack` and `tls-decrypt` into `services` remembered one of
 * those, and redirecting to a route that no longer exists landed back here and redirected
 * again, for ever.
 */
export const HOME_SECTIONS = ["services", "firewall"]

export function HomeRedirector(){
    const section = useSessionStore.getState().getHomeSection();
    const path = section && HOME_SECTIONS.includes(section) ? `/${section}` : `/services`
    return <Navigate to={path} replace/>
}

export async function resetfiregex(delete_data:boolean = false){
    const { status } = await postapi("reset",{delete:delete_data}) as ServerResponse;
    return (status === "ok"?undefined:status)
}

export const ipInterfacesQuery = () => useQuery({
    queryKey: ["ipinterfaces"],
    queryFn: async () => await getapi("interfaces") as IpInterface[],
})

export async function getstatus(){
    return await getapi(`status`) as ServerStatusResponse;
}

export async function logout(){
    useAuthStore.getState().clearAccessToken();
}

export async function setpassword(data:PasswordSend) {
    const { status, access_token } = await postapi("set-password",data) as ServerResponseToken;
    if (access_token)
        useAuthStore.getState().setAccessToken(access_token);
    return status === "ok"?undefined:status
}

/** Hand access control to a reverse proxy. Off only — see the backend's `set_auth_mode`. */
export async function setAuthMode(disabled: boolean) {
    const { status } = await postapi("auth-mode", { disabled }) as ServerResponse;
    return status === "ok" ? undefined : status
}

export async function changepassword(data:ChangePassword) {
    const { status, access_token } = await postapi("change-password",data) as ServerResponseToken;
    if (access_token)
        useAuthStore.getState().setAccessToken(access_token);
    return status === "ok"?undefined:status
}

export async function login(data:PasswordSend) {
    const form = {username: "login", password: data.password};
    const { status, access_token } = await postapi("login",form,true) as LoginResponse;
    if (access_token)
        useAuthStore.getState().setAccessToken(access_token);
    return access_token ? undefined : status ?? "Login failed";
}

export function errorNotify(title:string, description:string ){
    showNotification({
        autoClose: 2000,
        title: title,
        message: description,
        color: 'red',
        icon: <ImCross />,
    });
}

export function okNotify(title:string, description:string ){
    showNotification({
        autoClose: 2000,
        title: title,
        message: description,
        color: 'teal',
        icon: <TiTick />,
    });
}

export const makeid = (length:number) => {
    let result = '';
    const characters = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
    const charactersLength = characters.length;
    let counter = 0;
    while (counter < length) {
      result += characters.charAt(Math.floor(Math.random() * charactersLength));
      counter += 1;
    }
    return result;
}

/** A pattern as the API carries it: the base64 of its bytes. */
export const encodePattern = (text: string) =>
    btoa(Array.from(new TextEncoder().encode(text), byte => String.fromCharCode(byte)).join(""))

/**
 * And back. A pattern is bytes, and one stored by something else need not be text: what
 * is not UTF-8 is spelled `\xNN`, which matches the same bytes. Decoding it leniently
 * put replacement characters in the edit form, and saving that changed the pattern.
 */
export const decodePattern = (b64: string) => {
    const bytes = Uint8Array.from(atob(b64), c => c.charCodeAt(0))
    try {
        return new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes)
    } catch {
        return Array.from(bytes, byte => byte < 0x80 ? String.fromCharCode(byte)
            : `\\x${byte.toString(16)}`).join("")
    }
}
