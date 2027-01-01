package com.osinthub.app;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.InetSocketAddress;
import java.net.Proxy;
import java.net.Socket;
import java.net.URL;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.text.SimpleDateFormat;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Date;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;

public class OsintEngine {
    private static final String UA = "Mozilla/5.0 (Linux; Android 11; RMX3263) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Mobile Safari/537.36";

    private static class HttpResp {
        int status;
        String finalUrl;
        String server;
        String poweredBy;
        String body;
    }

    private static HttpResp httpGet(String urlStr, int timeoutMs, boolean acceptJson, int maxBytes, boolean useTor, Map<String, String> extraHeaders) {
        HttpResp resp = new HttpResp();
        resp.finalUrl = urlStr;
        resp.body = "";
        HttpURLConnection conn = null;
        try {
            URL url = new URL(urlStr);
            if (useTor) {
                Proxy proxy = new Proxy(Proxy.Type.SOCKS, new InetSocketAddress("127.0.0.1", 9050));
                conn = (HttpURLConnection) url.openConnection(proxy);
            } else {
                conn = (HttpURLConnection) url.openConnection();
            }
            conn.setInstanceFollowRedirects(true);
            conn.setConnectTimeout(timeoutMs);
            conn.setReadTimeout(timeoutMs);
            conn.setRequestProperty("User-Agent", UA);
            conn.setRequestProperty("Accept", acceptJson ? "application/json" : "*/*");
            if (extraHeaders != null) {
                for (Map.Entry<String, String> e : extraHeaders.entrySet()) {
                    conn.setRequestProperty(e.getKey(), e.getValue());
                }
            }
            resp.status = conn.getResponseCode();
            resp.finalUrl = conn.getURL().toString();
            resp.server = conn.getHeaderField("Server");
            resp.poweredBy = conn.getHeaderField("X-Powered-By");
            InputStream is = (resp.status >= 200 && resp.status < 400) ? conn.getInputStream() : conn.getErrorStream();
            if (is != null) {
                ByteArrayOutputStream bos = new ByteArrayOutputStream();
                byte[] buf = new byte[8192];
                int total = 0, n;
                while ((n = is.read(buf)) != -1 && total < maxBytes) {
                    int take = Math.min(n, maxBytes - total);
                    bos.write(buf, 0, take);
                    total += take;
                }
                resp.body = new String(bos.toByteArray(), StandardCharsets.UTF_8);
            }
        } catch (Exception e) {
            resp.status = 0;
            resp.body = e.getMessage() != null ? e.getMessage() : "";
        } finally {
            if (conn != null) conn.disconnect();
        }
        return resp;
    }

    private static HttpResp httpGet(String urlStr, int timeoutMs, boolean acceptJson, int maxBytes, boolean useTor) {
        return httpGet(urlStr, timeoutMs, acceptJson, maxBytes, useTor, null);
    }

    private static JSONObject httpJsonObj(String url, int timeoutMs, boolean useTor, Map<String, String> hdrs) {
        HttpResp r = httpGet(url, timeoutMs, true, 262144, useTor, hdrs);
        if (r.status == 200) {
            try { return new JSONObject(r.body); } catch (Exception ignored) {}
        }
        return null;
    }

    private static JSONObject httpJsonObj(String url, int timeoutMs, boolean useTor) {
        return httpJsonObj(url, timeoutMs, useTor, null);
    }

    private static JSONArray httpJsonArr(String url, int timeoutMs, boolean useTor) {
        HttpResp r = httpGet(url, timeoutMs, true, 524288, useTor, null);
        if (r.status == 200) {
            try { return new JSONArray(r.body); } catch (Exception ignored) {}
        }
        return null;
    }

    private static String enc(String s) {
        try { return URLEncoder.encode(s, "UTF-8"); } catch (Exception e) { return s; }
    }

    private static String key(JSONObject keys, String name) {
        if (keys == null) return "";
        return keys.optString(name, "").trim();
    }

    private static JSONArray dohQuery(String name, String rtype, boolean useTor) {
        JSONArray out = new JSONArray();
        JSONObject d = httpJsonObj("https://dns.google/resolve?name=" + enc(name) + "&type=" + enc(rtype), 9000, useTor);
        if (d != null && d.has("Answer")) {
            JSONArray ans = d.optJSONArray("Answer");
            if (ans != null) {
                for (int i = 0; i < ans.length(); i++) {
                    String data = ans.optJSONObject(i) != null ? ans.optJSONObject(i).optString("data", "") : "";
                    if (!data.isEmpty()) out.put(data);
                }
            }
        }
        return out;
    }

    private static String md5(String s) {
        try {
            MessageDigest md = MessageDigest.getInstance("MD5");
            byte[] dig = md.digest(s.getBytes(StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder();
            for (byte b : dig) sb.append(String.format("%02x", b & 0xff));
            return sb.toString();
        } catch (Exception e) { return ""; }
    }

    private static boolean looksLikePhone(String s) {
        String cleaned = s.replaceAll("[\\s\\-().]", "");
        return cleaned.matches("^\\+?\\d{10,15}$");
    }

    private static String normalizePhone(String s) {
        String digits = s.replaceAll("[^\\d+]", "");
        if (digits.startsWith("8") && digits.length() == 11) return "+7" + digits.substring(1);
        if (!digits.startsWith("+") && digits.length() >= 10) return "+" + digits;
        return digits;
    }

    private static String detectCryptoChain(String s) {
        if (s.matches("^0x[a-fA-F0-9]{40}$")) return "ETH";
        if (s.matches("^(bc1[a-zA-HJ-NP-Z0-9]{25,59}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})$")) return "BTC";
        if (s.matches("^T[1-9A-HJ-NP-Za-km-z]{33}$")) return "TRX";
        return null;
    }

    private static String[] classify(String raw) {
        String s = raw.trim();
        if (s.matches("(?i)^https?://.*")) return new String[]{"url", s};
        if (s.matches("^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}$")) return new String[]{"email", s.toLowerCase(Locale.US)};
        if (s.matches("^\\d{1,3}(\\.\\d{1,3}){3}$")) return new String[]{"ip", s};
        if (s.matches("(?i)^AS\\d{1,10}$")) return new String[]{"asn", s.toUpperCase(Locale.US)};
        if (s.matches("(?i)^([0-9a-f]{2}[:-]){5}[0-9a-f]{2}$") || s.matches("(?i)^([0-9a-f]{2}[:-]){2}[0-9a-f]{2}$")) return new String[]{"mac", s.toUpperCase(Locale.US)};
        if (detectCryptoChain(s) != null) return new String[]{"crypto", s};
        if (looksLikePhone(s)) return new String[]{"phone", normalizePhone(s)};
        if (s.matches("^(?:[a-zA-Z0-9-]+\\.)+[a-zA-Z]{2,}$") && !s.contains(" ")) return new String[]{"domain", s.toLowerCase(Locale.US)};
        if (s.matches("^@?[A-Za-z0-9._-]{3,39}$") && !s.contains(" ")) return new String[]{"username", s.startsWith("@") ? s.substring(1) : s};
        return new String[]{"text", s};
    }

    private static JSONObject mkLink(String name, String url) throws Exception {
        JSONObject o = new JSONObject();
        o.put("name", name);
        o.put("url", url);
        return o;
    }

    private static void addSearchEngineLinks(JSONArray links, String exactQuery) throws Exception {
        String q = enc("\"" + exactQuery + "\"");
        links.put(mkLink("Brave Search", "https://search.brave.com/search?q=" + q));
        links.put(mkLink("DuckDuckGo", "https://duckduckgo.com/?q=" + q));
        links.put(mkLink("Startpage", "https://www.startpage.com/do/dsearch?query=" + q));
        links.put(mkLink("Qwant", "https://www.qwant.com/?q=" + q));
        links.put(mkLink("Yandex", "https://yandex.ru/search/?text=" + q));
        links.put(mkLink("Google", "https://www.google.com/search?q=" + q));
        links.put(mkLink("VK Поиск", "https://vk.com/search?c%5Bq%5D=" + enc(exactQuery)));
        links.put(mkLink("VK (site:)", "https://yandex.ru/search/?text=site:vk.com+" + q));
        links.put(mkLink("MAX (site:)", "https://yandex.ru/search/?text=site:max.ru+" + q));
        links.put(mkLink("Ahmia (.onion)", "https://ahmia.fi/search/?q=" + enc(exactQuery)));
        links.put(mkLink("IntelX", "https://intelx.io/?s=" + enc(exactQuery)));
    }

    // === ASN PREFIXES LOOKUP (RIPE Stat — 100% keyless) ===
    private static JSONObject scanAsn(String asn, boolean useTor) throws Exception {
        JSONObject res = new JSONObject();
        res.put("type", "asn");
        res.put("target", asn);
        ExecutorService ex = Executors.newFixedThreadPool(2);
        Future<JSONObject> fOv = ex.submit(() -> httpJsonObj("https://stat.ripe.net/data/as-overview/data.json?resource=" + enc(asn), 10000, useTor));
        Future<JSONObject> fPf = ex.submit(() -> httpJsonObj("https://stat.ripe.net/data/announced-prefixes/data.json?resource=" + enc(asn), 12000, useTor));
        JSONObject ov = fOv.get();
        if (ov != null && ov.optJSONObject("data") != null) {
            JSONObject d = ov.optJSONObject("data");
            res.put("holder", d.optString("holder", ""));
            res.put("announced", d.optBoolean("announced", false));
        }
        JSONObject pf = fPf.get();
        JSONArray v4 = new JSONArray(), v6 = new JSONArray();
        if (pf != null && pf.optJSONObject("data") != null) {
            JSONArray arr = pf.optJSONObject("data").optJSONArray("prefixes");
            if (arr != null) {
                for (int i = 0; i < arr.length(); i++) {
                    String p = arr.getJSONObject(i).optString("prefix", "");
                    if (p.contains(":")) { if (v6.length() < 15) v6.put(p); }
                    else if (!p.isEmpty()) { if (v4.length() < 30) v4.put(p); }
                }
                res.put("total_prefixes", arr.length());
            }
        }
        ex.shutdown();
        res.put("ipv4_prefixes", v4);
        res.put("ipv6_prefixes", v6);
        JSONArray links = new JSONArray();
        links.put(mkLink("BGP.he.net", "https://bgp.he.net/" + asn));
        links.put(mkLink("PeeringDB", "https://www.peeringdb.com/search?q=" + asn));
        links.put(mkLink("Shodan ASN", "https://www.shodan.io/search?query=asn:" + asn));
        links.put(mkLink("RIPE Stat", "https://stat.ripe.net/app/launchpad/" + asn));
        res.put("links", links);
        return res;
    }

    // === MAC ADDRESS OUI LOOKUP (keyless) ===
    private static JSONObject scanMac(String mac, boolean useTor) throws Exception {
        JSONObject res = new JSONObject();
        res.put("type", "mac");
        res.put("target", mac);
        String cleanHex = mac.replaceAll("[^0-9A-F]", "");
        if (cleanHex.length() >= 2) {
            int firstByte = Integer.parseInt(cleanHex.substring(0, 2), 16);
            res.put("randomized_local", (firstByte & 0x02) != 0);
            res.put("multicast", (firstByte & 0x01) != 0);
        }
        HttpResp r = httpGet("https://api.macvendors.com/" + enc(mac), 9000, false, 1024, useTor);
        res.put("vendor", (r.status == 200 && !r.body.trim().isEmpty()) ? r.body.trim() : "Не найден (возможно рандомизированный MAC)");
        JSONArray links = new JSONArray();
        links.put(mkLink("MacVendors", "https://macvendors.com/"));
        links.put(mkLink("WiGLE", "https://wigle.net/"));
        addSearchEngineLinks(links, mac);
        res.put("links", links);
        return res;
    }

    // === CRYPTO WALLET SCANNER (100% keyless public blockchain APIs) ===
    private static JSONObject scanCrypto(String addr, boolean useTor) throws Exception {
        String chain = detectCryptoChain(addr);
        JSONObject res = new JSONObject();
        res.put("type", "crypto");
        res.put("target", addr);
        res.put("chain", chain);

        JSONArray links = new JSONArray();
        if ("BTC".equals(chain)) {
            JSONObject d = httpJsonObj("https://blockstream.info/api/address/" + enc(addr), 10000, useTor);
            if (d != null && d.optJSONObject("chain_stats") != null) {
                JSONObject cs = d.optJSONObject("chain_stats");
                long funded = cs.optLong("funded_txo_sum", 0);
                long spent = cs.optLong("spent_txo_sum", 0);
                res.put("tx_count", cs.optInt("tx_count", 0));
                res.put("balance", String.format(Locale.US, "%.8f BTC", (funded - spent) / 1e8));
                res.put("total_received", String.format(Locale.US, "%.8f BTC", funded / 1e8));
            }
            links.put(mkLink("Mempool.space", "https://mempool.space/address/" + addr));
            links.put(mkLink("Blockchair", "https://blockchair.com/bitcoin/address/" + addr));
            links.put(mkLink("Arkham", "https://platform.arkhamintelligence.com/explorer/address/" + addr));
            links.put(mkLink("Breadcrumbs", "https://www.breadcrumbs.app/reports/" + addr));
        } else if ("ETH".equals(chain)) {
            JSONObject d = httpJsonObj("https://api.blockcypher.com/v1/eth/main/addrs/" + enc(addr) + "/balance", 10000, useTor);
            if (d != null) {
                res.put("tx_count", d.optInt("n_tx", 0));
                res.put("balance", String.format(Locale.US, "%.6f ETH", d.optDouble("balance", 0) / 1e18));
                res.put("total_received", String.format(Locale.US, "%.6f ETH", d.optDouble("total_received", 0) / 1e18));
            }
            links.put(mkLink("Etherscan", "https://etherscan.io/address/" + addr));
            links.put(mkLink("DeBank", "https://debank.com/profile/" + addr));
            links.put(mkLink("Arkham", "https://platform.arkhamintelligence.com/explorer/address/" + addr));
            links.put(mkLink("Blockchair", "https://blockchair.com/ethereum/address/" + addr));
        } else if ("TRX".equals(chain)) {
            JSONObject d = httpJsonObj("https://apilist.tronscanapi.com/api/accountv2?address=" + enc(addr), 10000, useTor);
            if (d != null) {
                res.put("tx_count", d.optInt("totalTransactionCount", 0));
                res.put("balance", String.format(Locale.US, "%.2f TRX", d.optDouble("balance", 0) / 1e6));
            }
            links.put(mkLink("Tronscan", "https://tronscan.org/#/address/" + addr));
            links.put(mkLink("Arkham", "https://platform.arkhamintelligence.com/explorer/address/" + addr));
        }
        addSearchEngineLinks(links, addr);
        res.put("links", links);
        return res;
    }

    // === PHONE & OPERATOR ===
    private static String detectCountry(String digits) {
        if (digits.startsWith("77") || digits.startsWith("76")) return "Kazakhstan (+7)";
        if (digits.startsWith("7")) return "Russia (+7)";
        if (digits.startsWith("380")) return "Ukraine (+380)";
        if (digits.startsWith("375")) return "Belarus (+375)";
        if (digits.startsWith("998")) return "Uzbekistan (+998)";
        if (digits.startsWith("995")) return "Georgia (+995)";
        if (digits.startsWith("374")) return "Armenia (+374)";
        if (digits.startsWith("994")) return "Azerbaijan (+994)";
        if (digits.startsWith("996")) return "Kyrgyzstan (+996)";
        if (digits.startsWith("992")) return "Tajikistan (+992)";
        if (digits.startsWith("373")) return "Moldova (+373)";
        if (digits.startsWith("371")) return "Latvia (+371)";
        if (digits.startsWith("370")) return "Lithuania (+370)";
        if (digits.startsWith("372")) return "Estonia (+372)";
        if (digits.startsWith("1")) return "USA / Canada (+1)";
        if (digits.startsWith("44")) return "United Kingdom (+44)";
        if (digits.startsWith("49")) return "Germany (+49)";
        if (digits.startsWith("33")) return "France (+33)";
        if (digits.startsWith("39")) return "Italy (+39)";
        if (digits.startsWith("34")) return "Spain (+34)";
        if (digits.startsWith("48")) return "Poland (+48)";
        if (digits.startsWith("31")) return "Netherlands (+31)";
        if (digits.startsWith("41")) return "Switzerland (+41)";
        if (digits.startsWith("43")) return "Austria (+43)";
        if (digits.startsWith("420")) return "Czechia (+420)";
        if (digits.startsWith("90")) return "Turkey (+90)";
        if (digits.startsWith("971")) return "UAE (+971)";
        if (digits.startsWith("972")) return "Israel (+972)";
        if (digits.startsWith("86")) return "China (+86)";
        if (digits.startsWith("91")) return "India (+91)";
        if (digits.startsWith("81")) return "Japan (+81)";
        if (digits.startsWith("82")) return "South Korea (+82)";
        return "International (+" + digits.substring(0, Math.min(3, digits.length())) + ")";
    }

    private static String detectOperatorOffline(String digits) {
        if (digits.length() == 11 && digits.startsWith("79")) {
            int def = Integer.parseInt(digits.substring(1, 4));
            if (Arrays.asList(910,911,912,913,914,915,916,917,918,919,980,981,982,983,984,985,986,987,988,989).contains(def)) return "МТС (DEF " + def + ")";
            if (Arrays.asList(920,921,922,923,924,925,926,927,928,929,930,931,932,933,934,936,937,938,939).contains(def)) return "МегаФон (DEF " + def + ")";
            if (Arrays.asList(903,905,906,909,960,961,962,963,964,965,966,967,968,969).contains(def)) return "Билайн / ВымпелКом (DEF " + def + ")";
            if (Arrays.asList(900,901,902,904,908,950,951,952,953,977,991,992,993,994,995,996,999).contains(def)) {
                if (def == 999) return "Yota / МегаФон / Т-Мобайл / СберМобайл (DEF 999)";
                if (def == 995) return "Т-Мобайл / СберМобайл / МегаФон (DEF 995)";
                return "Tele2 (T2) / Ростелеком / MVNO (DEF " + def + ")";
            }
            if (def == 958) return "МТТ / Виртуальный оператор (DEF 958)";
            if (def == 978) return "К-Телеком / Волна / Миранда (Крым, DEF 978)";
            return "РФ мобильный (DEF " + def + ")";
        }
        if (digits.length() == 11 && digits.startsWith("77")) {
            String p = digits.substring(1, 4);
            if (p.equals("701") || p.equals("702") || p.equals("775") || p.equals("778")) return "Kcell / Activ (KZ)";
            if (p.equals("705") || p.equals("771") || p.equals("776") || p.equals("777")) return "Beeline KZ";
            if (p.equals("700") || p.equals("708")) return "Altel (KZ)";
            if (p.equals("707") || p.equals("747")) return "Tele2 KZ";
        }
        if (digits.startsWith("380") && digits.length() == 12) {
            String p = digits.substring(3, 5);
            if (Arrays.asList("67","68","96","97","98").contains(p)) return "Kyivstar (UA)";
            if (Arrays.asList("50","66","95","99").contains(p)) return "Vodafone UA";
            if (Arrays.asList("63","73","93").contains(p)) return "lifecell (UA)";
        }
        if (digits.startsWith("375") && digits.length() == 12) {
            String p = digits.substring(3, 5);
            if (p.equals("29") || p.equals("44")) return "A1 / МТС (BY)";
            if (p.equals("33")) return "МТС (BY)";
            if (p.equals("25")) return "life:) (BY)";
        }
        return "Оператор определяется по локальному реестру страны";
    }

    private static JSONObject scanPhone(String phone, boolean useTor, JSONObject apiKeys) throws Exception {
        String digits = phone.replaceAll("[^\\d]", "");
        JSONObject res = new JSONObject();
        res.put("type", "phone");
        res.put("target", phone);
        res.put("digits", digits);
        res.put("country", detectCountry(digits));
        res.put("operator_offline", detectOperatorOffline(digits));

        if (digits.length() == 11 && digits.startsWith("7")) {
            JSONObject vox = httpJsonObj("http://num.voxlink.ru/get/?num=" + digits, 8000, useTor);
            if (vox != null && vox.has("operator")) {
                JSONObject live = new JSONObject();
                live.put("operator", vox.optString("operator", ""));
                live.put("region", vox.optString("region", ""));
                live.put("mnp_checked", true);
                res.put("operator_live", live);
            } else {
                res.put("operator_live_note", "Live MNP (voxlink) работает с РФ IP; показан офлайн-справочник DEF");
            }
        }

        // Optional free AbstractAPI Phone Intelligence (100 req/mo free)
        String absKey = key(apiKeys, "abstract_phone");
        if (!absKey.isEmpty()) {
            JSONObject ab = httpJsonObj("https://phonevalidation.abstractapi.com/v1/?api_key=" + enc(absKey) + "&phone=" + enc(digits), 9000, useTor);
            if (ab != null && ab.optBoolean("valid", false)) {
                JSONObject live = res.optJSONObject("operator_live");
                if (live == null) live = new JSONObject();
                live.put("carrier_global", ab.optString("carrier", ""));
                live.put("line_type", ab.optString("type", ""));
                live.put("location", ab.optString("location", ""));
                res.put("operator_live", live);
            }
        }

        List<String> formats = new ArrayList<>();
        formats.add(phone);
        formats.add(digits);
        if (digits.length() == 11 && digits.startsWith("7")) {
            formats.add("8" + digits.substring(1));
            formats.add("+7 (" + digits.substring(1, 4) + ") " + digits.substring(4, 7) + "-" + digits.substring(7, 9) + "-" + digits.substring(9, 11));
        }
        res.put("formats", new JSONArray(formats));

        JSONArray links = new JSONArray();
        links.put(mkLink("Telegram", "https://t.me/" + phone));
        links.put(mkLink("WhatsApp", "https://wa.me/" + digits));
        links.put(mkLink("Truecaller", "https://www.truecaller.com/search/ru/" + digits));
        links.put(mkLink("Sync.me", "https://sync.me/search/?number=" + digits));
        addSearchEngineLinks(links, phone);
        if (digits.length() == 11 && digits.startsWith("7")) {
            String alt = "8" + digits.substring(1);
            links.put(mkLink("Brave (89xx)", "https://search.brave.com/search?q=" + enc("\"" + alt + "\"")));
            links.put(mkLink("Yandex (89xx)", "https://yandex.ru/search/?text=" + enc("\"" + alt + "\"")));
        }
        res.put("links", links);
        return res;
    }

    // === IP SCANNER (Shodan InternetDB + Reverse IP + Optional VT/AbuseIPDB/IPinfo) ===
    private static JSONObject scanIp(String ip, boolean useTor, JSONObject apiKeys) throws Exception {
        JSONObject res = new JSONObject();
        res.put("type", "ip");
        res.put("target", ip);

        ExecutorService ex = Executors.newFixedThreadPool(10);
        Future<JSONObject> fIpApi = ex.submit(() -> httpJsonObj("http://ip-api.com/json/" + enc(ip) + "?fields=status,country,regionName,city,isp,org,as,proxy,hosting,mobile,reverse", 9000, useTor));
        Future<JSONObject> fIpInfoFree = ex.submit(() -> httpJsonObj("https://ipinfo.io/" + enc(ip) + "/json", 9000, useTor));
        Future<JSONObject> fRipe = ex.submit(() -> httpJsonObj("https://stat.ripe.net/data/network-info/data.json?resource=" + enc(ip), 9000, useTor));
        Future<JSONObject> fRdap = ex.submit(() -> httpJsonObj("https://rdap.org/ip/" + enc(ip), 9000, useTor));
        Future<JSONObject> fIdb = ex.submit(() -> httpJsonObj("https://internetdb.shodan.io/" + enc(ip), 9000, useTor));
        Future<HttpResp> fRevIp = ex.submit(() -> httpGet("https://api.hackertarget.com/reverseiplookup/?q=" + enc(ip), 9000, false, 65536, useTor));
        Future<JSONObject> fOtx = ex.submit(() -> httpJsonObj("https://otx.alienvault.com/api/v1/indicators/IPv4/" + enc(ip) + "/general", 9000, useTor));

        String[] parts = ip.split("\\.");
        Future<JSONArray> fPtr = (parts.length == 4)
                ? ex.submit(() -> dohQuery(parts[3] + "." + parts[2] + "." + parts[1] + "." + parts[0] + ".in-addr.arpa", "PTR", useTor))
                : null;

        // Optional email-only free APIs
        String vtKey = key(apiKeys, "vt");
        Future<JSONObject> fVt = !vtKey.isEmpty() ? ex.submit(() -> {
            Map<String, String> h = new HashMap<>(); h.put("x-apikey", vtKey);
            return httpJsonObj("https://www.virustotal.com/api/v3/ip_addresses/" + enc(ip), 9000, useTor, h);
        }) : null;

        String abKey = key(apiKeys, "abuseipdb");
        Future<JSONObject> fAb = !abKey.isEmpty() ? ex.submit(() -> {
            Map<String, String> h = new HashMap<>(); h.put("Key", abKey);
            return httpJsonObj("https://api.abuseipdb.com/api/v2/check?ipAddress=" + enc(ip) + "&maxAgeInDays=90", 9000, useTor, h);
        }) : null;

        JSONObject geoOut = new JSONObject();
        JSONObject ia = fIpApi.get();
        if (ia != null && "success".equals(ia.optString("status"))) {
            geoOut.put("country", ia.optString("country", ""));
            geoOut.put("region", ia.optString("regionName", ""));
            geoOut.put("city", ia.optString("city", ""));
            geoOut.put("org", ia.optString("as", ia.optString("org", ia.optString("isp", ""))));
            List<String> flags = new ArrayList<>();
            if (ia.optBoolean("proxy", false)) flags.add("VPN/Proxy");
            if (ia.optBoolean("hosting", false)) flags.add("Datacenter/VPS");
            if (ia.optBoolean("mobile", false)) flags.add("Mobile Carrier");
            if (flags.isEmpty()) flags.add("Residential / ISP");
            res.put("ip_flags", new JSONArray(flags));
        }
        JSONObject iif = fIpInfoFree.get();
        if (iif != null && !iif.has("error")) {
            if (geoOut.optString("org", "").isEmpty() && iif.has("org")) geoOut.put("org", iif.optString("org"));
            if (iif.has("loc")) geoOut.put("loc", iif.optString("loc"));
            if (iif.has("timezone")) geoOut.put("timezone", iif.optString("timezone"));
            if (iif.optBoolean("anycast", false)) geoOut.put("anycast", true);
        }
        JSONObject ripe = fRipe.get();
        if (ripe != null && ripe.optJSONObject("data") != null) {
            String pref = ripe.optJSONObject("data").optString("prefix", "");
            if (!pref.isEmpty()) res.put("bgp_prefix", pref);
        }
        res.put("geo_asn", geoOut);

        JSONObject rdap = fRdap.get();
        if (rdap != null) res.put("rdap_org", rdap.optString("name", rdap.optString("handle", "")));
        res.put("ptr", fPtr != null ? fPtr.get() : new JSONArray());

        JSONObject idb = fIdb.get();
        if (idb != null && !idb.has("detail")) {
            res.put("ports", idb.optJSONArray("ports"));
            res.put("vulns", idb.optJSONArray("vulns"));
            res.put("cpes", idb.optJSONArray("cpes"));
            res.put("idb_hostnames", idb.optJSONArray("hostnames"));
        }

        HttpResp rev = fRevIp.get();
        if (rev.status == 200 && !rev.body.contains("error") && !rev.body.contains("API count") && !rev.body.contains("No DNS A")) {
            JSONArray rhosts = new JSONArray();
            int c = 0;
            for (String ln : rev.body.split("\n")) {
                ln = ln.trim();
                if (!ln.isEmpty() && ln.contains(".")) {
                    rhosts.put(ln);
                    if (++c >= 20) break;
                }
            }
            if (rhosts.length() > 0) res.put("reverse_ip_domains", rhosts);
        }

        JSONObject otx = fOtx.get();
        if (otx != null && otx.optJSONObject("pulse_info") != null) {
            res.put("otx_pulses", otx.optJSONObject("pulse_info").optInt("count", 0));
        }

        if (fVt != null) {
            JSONObject vt = fVt.get();
            if (vt != null && vt.optJSONObject("data") != null) {
                JSONObject stats = vt.optJSONObject("data").optJSONObject("attributes").optJSONObject("last_analysis_stats");
                if (stats != null) res.put("virustotal", stats);
            }
        }
        if (fAb != null) {
            JSONObject ab = fAb.get();
            if (ab != null && ab.optJSONObject("data") != null) {
                JSONObject d = ab.optJSONObject("data");
                res.put("abuse_score", d.optInt("abuseConfidenceScore", 0) + "% (" + d.optInt("totalReports", 0) + " reports)");
            }
        }
        ex.shutdown();

        JSONArray links = new JSONArray();
        links.put(mkLink("Shodan", "https://www.shodan.io/host/" + ip));
        links.put(mkLink("Censys", "https://search.censys.io/hosts/" + ip));
        links.put(mkLink("VirusTotal", "https://www.virustotal.com/gui/ip-address/" + ip));
        links.put(mkLink("AbuseIPDB", "https://www.abuseipdb.com/check/" + ip));
        links.put(mkLink("BGP.he.net", "https://bgp.he.net/ip/" + ip));
        links.put(mkLink("GreyNoise", "https://viz.greynoise.io/ip/" + ip));
        addSearchEngineLinks(links, ip);
        res.put("links", links);
        return res;
    }

    // Direct TLS certificate inspector (no API needed!)
    private static JSONObject inspectTlsCert(String domain) {
        JSONObject out = new JSONObject();
        try {
            SSLSocketFactory sf = (SSLSocketFactory) SSLSocketFactory.getDefault();
            try (SSLSocket sock = (SSLSocket) sf.createSocket()) {
                sock.connect(new InetSocketAddress(domain, 443), 6000);
                sock.setSoTimeout(6000);
                sock.startHandshake();
                Certificate[] certs = sock.getSession().getPeerCertificates();
                if (certs != null && certs.length > 0 && certs[0] instanceof X509Certificate) {
                    X509Certificate xc = (X509Certificate) certs[0];
                    out.put("subject", xc.getSubjectX500Principal().getName());
                    out.put("issuer", xc.getIssuerX500Principal().getName());
                    SimpleDateFormat sdf = new SimpleDateFormat("yyyy-MM-dd", Locale.US);
                    out.put("valid_until", sdf.format(xc.getNotAfter()));
                    Collection<List<?>> sans = xc.getSubjectAlternativeNames();
                    if (sans != null) {
                        JSONArray sanArr = new JSONArray();
                        int c = 0;
                        for (List<?> item : sans) {
                            if (item.size() >= 2 && item.get(1) instanceof String) {
                                sanArr.put(item.get(1));
                                if (++c >= 15) break;
                            }
                        }
                        out.put("sans", sanArr);
                    }
                }
            }
        } catch (Exception ignored) {}
        return out;
    }

    // === DOMAIN SCANNER ===
    private static JSONObject scanDomain(String domain, List<String[]> pivots, boolean useTor, JSONObject apiKeys) throws Exception {
        JSONObject res = new JSONObject();
        res.put("type", "domain");
        res.put("target", domain);

        ExecutorService ex = Executors.newFixedThreadPool(12);
        Future<JSONArray> fA = ex.submit(() -> dohQuery(domain, "A", useTor));
        Future<JSONArray> fAAAA = ex.submit(() -> dohQuery(domain, "AAAA", useTor));
        Future<JSONArray> fMX = ex.submit(() -> dohQuery(domain, "MX", useTor));
        Future<JSONArray> fNS = ex.submit(() -> dohQuery(domain, "NS", useTor));
        Future<JSONArray> fTXT = ex.submit(() -> dohQuery(domain, "TXT", useTor));
        Future<JSONObject> fRdap = ex.submit(() -> httpJsonObj("https://rdap.org/domain/" + enc(domain), 11000, useTor));
        Future<JSONArray> fCrt = ex.submit(() -> httpJsonArr("https://crt.sh/?q=%25." + enc(domain) + "&output=json", 13000, useTor));
        Future<JSONObject> fWb = ex.submit(() -> httpJsonObj("https://archive.org/wayback/available?url=" + enc(domain), 9000, useTor));
        Future<JSONArray> fCdx = ex.submit(() -> httpJsonArr("https://web.archive.org/cdx/search/cdx?url=" + enc(domain) + "/*&output=json&fl=original&collapse=urlkey&limit=20", 11000, useTor));
        Future<HttpResp> fHttp = ex.submit(() -> httpGet("https://" + domain, 9000, false, 65536, useTor));
        Future<HttpResp> fHt = ex.submit(() -> httpGet("https://api.hackertarget.com/hostsearch/?q=" + enc(domain), 9000, false, 65536, useTor));
        Future<JSONObject> fUrlscan = ex.submit(() -> httpJsonObj("https://urlscan.io/api/v1/search/?q=domain:" + enc(domain) + "&size=5", 9000, useTor));
        Future<JSONObject> fOtx = ex.submit(() -> httpJsonObj("https://otx.alienvault.com/api/v1/indicators/domain/" + enc(domain) + "/general", 9000, useTor));
        Future<JSONObject> fTls = !useTor ? ex.submit(() -> inspectTlsCert(domain)) : null;

        String vtKey = key(apiKeys, "vt");
        Future<JSONObject> fVt = !vtKey.isEmpty() ? ex.submit(() -> {
            Map<String, String> h = new HashMap<>(); h.put("x-apikey", vtKey);
            return httpJsonObj("https://www.virustotal.com/api/v3/domains/" + enc(domain), 9000, useTor, h);
        }) : null;

        String hunterKey = key(apiKeys, "hunter");
        Future<JSONObject> fHunter = !hunterKey.isEmpty() ? ex.submit(() ->
            httpJsonObj("https://api.hunter.io/v2/domain-search?domain=" + enc(domain) + "&limit=10&api_key=" + enc(hunterKey), 9000, useTor)
        ) : null;

        JSONObject dns = new JSONObject();
        JSONArray aRecs = fA.get();
        dns.put("A", aRecs);
        dns.put("AAAA", fAAAA.get());
        dns.put("MX", fMX.get());
        dns.put("NS", fNS.get());
        dns.put("TXT", fTXT.get());
        res.put("dns", dns);

        for (int i = 0; i < Math.min(2, aRecs.length()); i++) {
            pivots.add(new String[]{"ip", aRecs.getString(i)});
        }

        JSONObject rdapOut = new JSONObject();
        JSONObject rdap = fRdap.get();
        if (rdap != null) {
            rdapOut.put("status", rdap.optJSONArray("status"));
            JSONArray evs = rdap.optJSONArray("events");
            if (evs != null) {
                for (int i = 0; i < evs.length(); i++) {
                    JSONObject ev = evs.optJSONObject(i);
                    if (ev != null) rdapOut.put(ev.optString("eventAction", ""), ev.optString("eventDate", ""));
                }
            }
        }
        res.put("rdap", rdapOut);

        TreeSet<String> subs = new TreeSet<>();
        JSONArray crt = fCrt.get();
        if (crt != null) {
            for (int i = 0; i < crt.length(); i++) {
                JSONObject row = crt.optJSONObject(i);
                if (row == null) continue;
                for (String ln : row.optString("name_value", "").split("\n")) {
                    ln = ln.trim().toLowerCase(Locale.US);
                    if (ln.startsWith("*.")) ln = ln.substring(2);
                    if (ln.endsWith(domain) && !ln.equals(domain) && !ln.contains(" ")) subs.add(ln);
                }
            }
        }
        HttpResp ht = fHt.get();
        if (ht.status == 200 && !ht.body.contains("error") && !ht.body.contains("API count exceeded")) {
            for (String ln : ht.body.split("\n")) {
                String[] p = ln.split(",");
                if (p.length >= 1) {
                    String h = p[0].trim().toLowerCase(Locale.US);
                    if (h.endsWith(domain) && !h.equals(domain)) subs.add(h);
                }
            }
        }
        JSONArray subArr = new JSONArray();
        int cnt = 0;
        for (String s : subs) { if (cnt++ >= 60) break; subArr.put(s); }
        res.put("subdomains", subArr);

        JSONObject wb = fWb.get();
        if (wb != null && wb.optJSONObject("archived_snapshots") != null) {
            JSONObject snap = wb.optJSONObject("archived_snapshots").optJSONObject("closest");
            if (snap != null) {
                JSONObject wbo = new JSONObject();
                wbo.put("timestamp", snap.optString("timestamp", ""));
                wbo.put("url", snap.optString("url", ""));
                res.put("wayback", wbo);
            }
        }
        JSONArray cdx = fCdx.get();
        if (cdx != null && cdx.length() > 1) {
            JSONArray histUrls = new JSONArray();
            for (int i = 1; i < Math.min(16, cdx.length()); i++) {
                JSONArray row = cdx.optJSONArray(i);
                if (row != null && row.length() > 0) histUrls.put(row.optString(0, ""));
            }
            if (histUrls.length() > 0) res.put("wayback_urls", histUrls);
        }

        JSONObject us = fUrlscan.get();
        if (us != null && us.optJSONArray("results") != null) res.put("urlscan_hits", us.optJSONArray("results").length());
        JSONObject otx = fOtx.get();
        if (otx != null && otx.optJSONObject("pulse_info") != null) res.put("otx_pulses", otx.optJSONObject("pulse_info").optInt("count", 0));

        if (fTls != null) {
            JSONObject tls = fTls.get();
            if (tls != null && tls.length() > 0) res.put("tls_cert", tls);
        }
        if (fVt != null) {
            JSONObject vt = fVt.get();
            if (vt != null && vt.optJSONObject("data") != null) {
                JSONObject stats = vt.optJSONObject("data").optJSONObject("attributes").optJSONObject("last_analysis_stats");
                if (stats != null) res.put("virustotal", stats);
            }
        }
        if (fHunter != null) {
            JSONObject hu = fHunter.get();
            if (hu != null && hu.optJSONObject("data") != null) {
                JSONArray emails = hu.optJSONObject("data").optJSONArray("emails");
                if (emails != null && emails.length() > 0) {
                    JSONArray outE = new JSONArray();
                    for (int i = 0; i < Math.min(8, emails.length()); i++) {
                        outE.put(emails.getJSONObject(i).optString("value", ""));
                    }
                    res.put("hunter_emails", outE);
                }
            }
        }

        HttpResp hr = fHttp.get();
        JSONObject httpObj = new JSONObject();
        httpObj.put("status", hr.status);
        httpObj.put("final_url", hr.finalUrl);
        Matcher tm = Pattern.compile("<title[^>]*>(.*?)</title>", Pattern.CASE_INSENSITIVE | Pattern.DOTALL).matcher(hr.body);
        httpObj.put("title", tm.find() ? tm.group(1).replaceAll("\\s+", " ").trim() : "");
        if (hr.server != null) httpObj.put("server", hr.server);
        if (hr.poweredBy != null) httpObj.put("powered_by", hr.poweredBy);
        res.put("http", httpObj);
        ex.shutdown();

        JSONArray links = new JSONArray();
        links.put(mkLink("crt.sh", "https://crt.sh/?q=%25." + domain));
        links.put(mkLink("Wayback", "https://web.archive.org/web/*/" + domain));
        links.put(mkLink("Archive.ph", "https://archive.ph/" + domain));
        links.put(mkLink("VirusTotal", "https://www.virustotal.com/gui/domain/" + domain));
        links.put(mkLink("URLScan", "https://urlscan.io/search/#domain:" + domain));
        links.put(mkLink("SecurityTrails", "https://securitytrails.com/domain/" + domain + "/dns"));
        links.put(mkLink("Shodan", "https://www.shodan.io/search?query=hostname:" + enc(domain)));
        links.put(mkLink("Brave site:", "https://search.brave.com/search?q=site:" + enc(domain)));
        links.put(mkLink("Google site:", "https://www.google.com/search?q=site:" + enc(domain)));
        links.put(mkLink("Docs/PDF Dork", "https://www.google.com/search?q=site:" + enc(domain) + "+filetype:pdf+OR+filetype:xlsx+OR+filetype:docx"));
        links.put(mkLink("Index Of Dork", "https://www.google.com/search?q=site:" + enc(domain) + "+intitle:\"index+of\""));
        links.put(mkLink("GitHub Code", "https://github.com/search?q=" + enc("\"" + domain + "\"") + "&type=code"));
        links.put(mkLink("Ahmia (.onion)", "https://ahmia.fi/search/?q=" + enc(domain)));
        res.put("links", links);
        return res;
    }

    // 70+ public username platforms (parallel 20-thread engine)
    private static final String[][] SITES = {
        {"GitHub", "https://api.github.com/users/%s", "json_github"},
        {"Bluesky", "https://public.api.bsky.app/xrpc/app.bsky.actor.getProfile?actor=%s.bsky.social", "json_bsky"},
        {"Reddit", "https://www.reddit.com/user/%s/about.json", "json_reddit"},
        {"GitLab", "https://gitlab.com/api/v4/users?username=%s", "json_list"},
        {"Keybase", "https://keybase.io/_/api/1.0/user/lookup.json?usernames=%s", "json_keybase"},
        {"HackerNews", "https://hacker-news.firebaseio.com/v0/user/%s.json", "json_not_null"},
        {"Dev.to", "https://dev.to/api/users/by_username?url=%s", "status_200"},
        {"Bitbucket", "https://api.bitbucket.org/2.0/users/%s", "status_200"},
        {"Codeberg", "https://codeberg.org/api/v1/users/%s", "status_200"},
        {"HuggingFace", "https://huggingface.co/api/users/%s/overview", "status_200"},
        {"PyPI", "https://pypi.org/user/%s/", "status_200"},
        {"npm", "https://www.npmjs.com/~%s", "status_200"},
        {"RubyGems", "https://rubygems.org/profiles/%s", "status_200"},
        {"Crates.io", "https://crates.io/api/v1/users/%s", "status_200"},
        {"DockerHub", "https://hub.docker.com/v2/users/%s/", "status_200"},
        {"Replit", "https://replit.com/@%s", "status_200"},
        {"Kaggle", "https://www.kaggle.com/%s", "status_200"},
        {"SourceForge", "https://sourceforge.net/u/%s/profile/", "status_200"},
        {"Launchpad", "https://launchpad.net/~%s", "status_200"},
        {"HackerOne", "https://hackerone.com/%s", "status_200"},
        {"Bugcrowd", "https://bugcrowd.com/%s", "status_200"},
        {"TryHackMe", "https://tryhackme.com/p/%s", "status_200"},
        {"Codeforces", "https://codeforces.com/api/user.info?handles=%s", "body_contains:\"status\":\"OK\""},
        {"LeetCode", "https://leetcode.com/u/%s/", "status_200"},
        {"Codewars", "https://www.codewars.com/api/v1/users/%s", "status_200"},
        {"Telegram", "https://t.me/%s", "body_contains:tgme_page_title"},
        {"MAX", "https://max.ru/%s", "status_200"},
        {"VK", "https://vk.com/%s", "status_200"},
        {"Habr", "https://habr.com/ru/users/%s/", "status_200"},
        {"Pikabu", "https://pikabu.ru/@%s", "status_200"},
        {"VC.ru", "https://vc.ru/u/%s", "status_200"},
        {"DTF", "https://dtf.ru/u/%s", "status_200"},
        {"Drive2", "https://www.drive2.ru/users/%s/", "status_200"},
        {"LiveJournal", "https://%s.livejournal.com/", "status_200"},
        {"Mastodon.social", "https://mastodon.social/@%s", "status_200"},
        {"Fosstodon", "https://fosstodon.org/@%s", "status_200"},
        {"Medium", "https://medium.com/@%s", "status_200"},
        {"Substack", "https://substack.com/@%s", "status_200"},
        {"Hashnode", "https://hashnode.com/@%s", "status_200"},
        {"YouTube", "https://www.youtube.com/@%s", "status_200"},
        {"Twitch", "https://www.twitch.tv/%s", "body_contains:isLiveBroadcast"},
        {"Steam", "https://steamcommunity.com/id/%s", "body_not_contains:The specified profile could not be found"},
        {"SoundCloud", "https://soundcloud.com/%s", "status_200"},
        {"Bandcamp", "https://bandcamp.com/%s", "status_200"},
        {"Mixcloud", "https://www.mixcloud.com/%s/", "status_200"},
        {"Vimeo", "https://vimeo.com/%s", "status_200"},
        {"Pinterest", "https://www.pinterest.com/%s/", "status_200"},
        {"Flickr", "https://www.flickr.com/people/%s/", "status_200"},
        {"Tumblr", "https://%s.tumblr.com/", "status_200"},
        {"Behance", "https://www.behance.net/%s", "status_200"},
        {"Dribbble", "https://dribbble.com/%s", "status_200"},
        {"ArtStation", "https://www.artstation.com/%s", "status_200"},
        {"DeviantArt", "https://www.deviantart.com/%s", "status_200"},
        {"Unsplash", "https://unsplash.com/@%s", "status_200"},
        {"Linktree", "https://linktr.ee/%s", "status_200"},
        {"About.me", "https://about.me/%s", "status_200"},
        {"Carrd", "https://%s.carrd.co/", "status_200"},
        {"Lichess", "https://lichess.org/api/user/%s", "status_200"},
        {"Chess.com", "https://api.chess.com/pub/player/%s", "status_200"},
        {"Letterboxd", "https://letterboxd.com/%s/", "status_200"},
        {"MyAnimeList", "https://myanimelist.net/profile/%s", "status_200"},
        {"Anilist", "https://anilist.co/user/%s/", "status_200"},
        {"Last.fm", "https://www.last.fm/user/%s", "status_200"},
        {"Patreon", "https://www.patreon.com/%s", "status_200"},
        {"Ko-fi", "https://ko-fi.com/%s", "status_200"},
        {"BuyMeACoffee", "https://www.buymeacoffee.com/%s", "status_200"},
        {"Scratch", "https://api.scratch.mit.edu/users/%s", "status_200"},
        {"Archive.org", "https://archive.org/details/@%s", "status_200"},
        {"Pastebin", "https://pastebin.com/u/%s", "status_200"},
        {"Wikipedia", "https://en.wikipedia.org/wiki/User:%s", "status_200"},
        {"Gravatar", "https://en.gravatar.com/%s.json", "status_200"},
    };

    private static JSONObject scanUsername(String u, List<String[]> pivots, boolean useTor, JSONObject apiKeys) throws Exception {
        JSONObject res = new JSONObject();
        res.put("type", "username");
        res.put("target", u);
        res.put("checked_sites", SITES.length);

        // Optional free VK Service Token API lookup (dev.vk.com)
        String vkToken = key(apiKeys, "vk_token");
        if (!vkToken.isEmpty()) {
            JSONObject vkResp = httpJsonObj(
                "https://api.vk.com/method/users.get?user_ids=" + enc(u) +
                "&fields=city,country,status,site,followers_count,verified,domain&access_token=" + enc(vkToken) + "&v=5.199",
                9000, useTor
            );
            if (vkResp != null && vkResp.optJSONArray("response") != null && vkResp.optJSONArray("response").length() > 0) {
                JSONObject v = vkResp.optJSONArray("response").getJSONObject(0);
                JSONObject vko = new JSONObject();
                vko.put("id", v.optLong("id"));
                vko.put("name", (v.optString("first_name", "") + " " + v.optString("last_name", "")).trim());
                if (v.optJSONObject("city") != null) vko.put("city", v.optJSONObject("city").optString("title", ""));
                if (v.optJSONObject("country") != null) vko.put("country", v.optJSONObject("country").optString("title", ""));
                if (!v.optString("status", "").isEmpty()) vko.put("status", v.optString("status"));
                if (v.has("followers_count")) vko.put("followers", v.optInt("followers_count"));
                if (!v.optString("site", "").isEmpty()) {
                    vko.put("site", v.optString("site"));
                    try {
                        String s = v.optString("site");
                        URL su = new URL(s.matches("(?i)^https?://.*") ? s : "https://" + s);
                        if (su.getHost() != null && !su.getHost().isEmpty()) {
                            pivots.add(new String[]{"domain", su.getHost().toLowerCase(Locale.US)});
                        }
                    } catch (Exception ignored) {}
                }
                res.put("vk_api", vko);
            }
        }

        ExecutorService ex = Executors.newFixedThreadPool(20);
        List<Future<JSONObject>> futs = new ArrayList<>();
        for (String[] site : SITES) {
            futs.add(ex.submit(() -> {
                String name = site[0], url = String.format(site[1], enc(u)), mode = site[2];
                HttpResp r = httpGet(url, 8000, mode.startsWith("json"), 131072, useTor);
                boolean found = false;
                String profUrl = r.finalUrl;
                JSONObject extra = new JSONObject();
                try {
                    if ("json_github".equals(mode) && r.status == 200) {
                        JSONObject d = new JSONObject(r.body);
                        found = true;
                        profUrl = d.optString("html_url", "https://github.com/" + u);
                        for (String k : new String[]{"name", "bio", "blog", "company", "location", "twitter_username"}) {
                            String v = d.optString(k, "");
                            if (!v.isEmpty() && !"null".equals(v)) extra.put(k, v);
                        }
                    } else if ("json_bsky".equals(mode) && r.status == 200) {
                        JSONObject d = new JSONObject(r.body);
                        if (d.has("did")) {
                            found = true;
                            profUrl = "https://bsky.app/profile/" + d.optString("handle", u + ".bsky.social");
                            if (!d.optString("displayName", "").isEmpty()) extra.put("name", d.optString("displayName"));
                            if (!d.optString("description", "").isEmpty()) extra.put("bio", d.optString("description").substring(0, Math.min(100, d.optString("description").length())));
                        }
                    } else if ("json_reddit".equals(mode) && r.status == 200) {
                        JSONObject d = new JSONObject(r.body).optJSONObject("data");
                        if (d != null && !d.optString("name", "").isEmpty()) {
                            found = true;
                            profUrl = "https://www.reddit.com/user/" + u;
                            extra.put("karma", d.optInt("total_karma"));
                        }
                    } else if ("json_list".equals(mode) && r.status == 200) {
                        JSONArray arr = new JSONArray(r.body);
                        if (arr.length() > 0) {
                            found = true;
                            profUrl = arr.getJSONObject(0).optString("web_url", "https://gitlab.com/" + u);
                        }
                    } else if ("json_keybase".equals(mode) && r.status == 200) {
                        JSONArray them = new JSONObject(r.body).optJSONArray("them");
                        if (them != null && them.length() > 0 && !them.isNull(0)) {
                            found = true;
                            profUrl = "https://keybase.io/" + u;
                        }
                    } else if ("json_not_null".equals(mode) && r.status == 200) {
                        String t = r.body.trim();
                        if (!t.isEmpty() && !"null".equals(t)) {
                            found = true;
                            profUrl = "https://news.ycombinator.com/user?id=" + u;
                        }
                    } else if ("status_200".equals(mode)) {
                        found = (r.status == 200);
                        if ("Dev.to".equals(name)) profUrl = "https://dev.to/" + u;
                        else if ("DockerHub".equals(name)) profUrl = "https://hub.docker.com/u/" + u;
                        else if ("Bitbucket".equals(name)) profUrl = "https://bitbucket.org/" + u;
                        else if ("Codeberg".equals(name)) profUrl = "https://codeberg.org/" + u;
                        else if ("HuggingFace".equals(name)) profUrl = "https://huggingface.co/" + u;
                        else if ("Crates.io".equals(name)) profUrl = "https://crates.io/users/" + u;
                        else if ("Codewars".equals(name)) profUrl = "https://www.codewars.com/users/" + u;
                        else if ("Lichess".equals(name)) profUrl = "https://lichess.org/@/" + u;
                        else if ("Chess.com".equals(name)) profUrl = "https://www.chess.com/member/" + u;
                        else if ("Scratch".equals(name)) profUrl = "https://scratch.mit.edu/users/" + u;
                        else if ("VK".equals(name)) {
                            Matcher tm = Pattern.compile("<title[^>]*>(.*?)</title>", Pattern.CASE_INSENSITIVE | Pattern.DOTALL).matcher(r.body);
                            if (tm.find()) {
                                String t = tm.group(1).replaceAll("\\s+", " ").replace("| ВКонтакте", "").replace("| VK", "").trim();
                                if (!t.isEmpty() && !t.equalsIgnoreCase("VK")) extra.put("title", t);
                            }
                        }
                    } else if (mode.startsWith("body_contains:")) {
                        String needle = mode.substring("body_contains:".length());
                        found = (r.status == 200 && r.body.contains(needle));
                        if (found && "Telegram".equals(name)) {
                            Matcher m = Pattern.compile("<div class=\"tgme_page_title\"[^>]*><span[^>]*>(.*?)</span>", Pattern.DOTALL).matcher(r.body);
                            if (m.find()) extra.put("title", m.group(1).replaceAll("<[^>]+>", "").trim());
                        } else if (found && "Codeforces".equals(name)) {
                            profUrl = "https://codeforces.com/profile/" + u;
                        }
                    } else if (mode.startsWith("body_not_contains:")) {
                        String needle = mode.substring("body_not_contains:".length());
                        found = (r.status == 200 && !r.body.contains(needle));
                    }
                } catch (Exception ignored) {}
                if (!found) return null;
                JSONObject item = new JSONObject();
                item.put("site", name);
                item.put("url", profUrl);
                item.put("extra", extra);
                return item;
            }));
        }

        JSONArray profs = new JSONArray();
        for (Future<JSONObject> f : futs) {
            JSONObject item = f.get();
            if (item != null) {
                profs.put(item);
                JSONObject exObj = item.optJSONObject("extra");
                if (exObj != null && exObj.has("blog")) {
                    String blog = exObj.optString("blog", "");
                    if (!blog.isEmpty()) {
                        try {
                            URL bu = new URL(blog.matches("(?i)^https?://.*") ? blog : "https://" + blog);
                            if (bu.getHost() != null && !bu.getHost().isEmpty()) {
                                pivots.add(new String[]{"domain", bu.getHost().toLowerCase(Locale.US)});
                            }
                        } catch (Exception ignored) {}
                    }
                }
            }
        }
        ex.shutdown();
        res.put("profiles", profs);

        JSONArray links = new JSONArray();
        addSearchEngineLinks(links, u);
        links.put(mkLink("WhatsMyName", "https://whatsmyname.app/"));
        links.put(mkLink("GitHub Code", "https://github.com/search?q=" + enc("\"" + u + "\"") + "&type=code"));
        res.put("links", links);
        return res;
    }

    private static final Set<String> DISPOSABLE = new HashSet<>(Arrays.asList(
        "guerrillamail.com","sharklasers.com","10minutemail.com","tempmail.com","temp-mail.org",
        "yopmail.com","mailinator.com","trashmail.com","throwawaymail.com","dispostable.com",
        "getnada.com","maildrop.cc","mohmal.com","emailondeck.com","fakeinbox.com","mintemail.com"
    ));

    private static String fingerprintMx(JSONArray mx) {
        String joined = mx.toString().toLowerCase(Locale.US);
        if (joined.contains("google") || joined.contains("aspmx")) return "Google Workspace / Gmail";
        if (joined.contains("outlook") || joined.contains("protection.outlook")) return "Microsoft 365 / Outlook";
        if (joined.contains("yandex")) return "Yandex 360 / Mail";
        if (joined.contains("mail.ru")) return "Mail.ru / VK WorkMail";
        if (joined.contains("protonmail") || joined.contains("proton.ch")) return "Proton Mail";
        if (joined.contains("fastmail")) return "Fastmail";
        if (joined.contains("zoho")) return "Zoho Mail";
        if (joined.contains("cloudflare")) return "Cloudflare Email Routing";
        if (joined.contains("icloud") || joined.contains("me.com")) return "Apple iCloud Mail";
        return "Custom / Self-hosted MX";
    }

    private static JSONObject scanEmail(String email, List<String[]> pivots, boolean useTor) throws Exception {
        String[] parts = email.split("@", 2);
        String user = parts[0], dom = parts[1];
        String h = md5(email);
        JSONObject res = new JSONObject();
        res.put("type", "email");
        res.put("target", email);
        res.put("md5", h);
        res.put("disposable", DISPOSABLE.contains(dom));

        JSONObject grav = httpJsonObj("https://en.gravatar.com/" + h + ".json", 9000, useTor);
        if (grav != null && grav.optJSONArray("entry") != null && grav.optJSONArray("entry").length() > 0) {
            JSONObject e0 = grav.optJSONArray("entry").getJSONObject(0);
            JSONObject go = new JSONObject();
            go.put("displayName", e0.optString("displayName", ""));
            go.put("preferredUsername", e0.optString("preferredUsername", ""));
            go.put("profileUrl", e0.optString("profileUrl", ""));
            res.put("gravatar", go);
        }

        JSONObject gh = httpJsonObj("https://api.github.com/search/users?q=" + enc(email) + "+in:email", 9000, useTor);
        if (gh != null && gh.optInt("total_count", 0) > 0 && gh.optJSONArray("items") != null) {
            JSONObject u0 = gh.optJSONArray("items").optJSONObject(0);
            if (u0 != null) {
                res.put("github_match", u0.optString("html_url", ""));
                if (!u0.optString("login", "").isEmpty()) pivots.add(new String[]{"username", u0.optString("login")});
            }
        }

        JSONArray mx = dohQuery(dom, "MX", useTor);
        res.put("domain_mx", mx);
        res.put("mail_provider", fingerprintMx(mx));
        JSONArray spfDm = new JSONArray();
        JSONArray txts = dohQuery(dom, "TXT", useTor);
        for (int i = 0; i < txts.length(); i++) {
            String t = txts.getString(i);
            if (t.toLowerCase(Locale.US).contains("spf")) spfDm.put(t);
        }
        JSONArray dms = dohQuery("_dmarc." + dom, "TXT", useTor);
        for (int i = 0; i < dms.length(); i++) spfDm.put(dms.getString(i));
        res.put("domain_spf_dmarc", spfDm);

        pivots.add(new String[]{"username", user});
        Set<String> common = new HashSet<>(Arrays.asList("gmail.com","yahoo.com","outlook.com","hotmail.com","icloud.com","mail.ru","yandex.ru","proton.me","protonmail.com"));
        if (!common.contains(dom)) pivots.add(new String[]{"domain", dom});

        JSONArray links = new JSONArray();
        links.put(mkLink("Epieos", "https://epieos.com/?q=" + enc(email)));
        links.put(mkLink("HaveIBeenPwned", "https://haveibeenpwned.com/"));
        links.put(mkLink("Gravatar", "https://www.gravatar.com/avatar/" + h + "?s=400&d=404"));
        addSearchEngineLinks(links, email);
        res.put("links", links);
        return res;
    }

    private static JSONArray traceRedirects(String startUrl, boolean useTor) {
        JSONArray hops = new JSONArray();
        String cur = startUrl;
        for (int i = 0; i < 8; i++) {
            HttpURLConnection conn = null;
            try {
                URL u = new URL(cur);
                conn = useTor
                    ? (HttpURLConnection) u.openConnection(new Proxy(Proxy.Type.SOCKS, new InetSocketAddress("127.0.0.1", 9050)))
                    : (HttpURLConnection) u.openConnection();
                conn.setInstanceFollowRedirects(false);
                conn.setConnectTimeout(8000);
                conn.setReadTimeout(8000);
                conn.setRequestProperty("User-Agent", UA);
                int st = conn.getResponseCode();
                String loc = conn.getHeaderField("Location");
                hops.put("HTTP " + st + " → " + cur);
                if (st >= 300 && st < 400 && loc != null && !loc.isEmpty()) {
                    cur = new URL(u, loc).toString();
                } else {
                    break;
                }
            } catch (Exception e) {
                hops.put("ERR → " + cur);
                break;
            } finally {
                if (conn != null) conn.disconnect();
            }
        }
        return hops;
    }

    private static JSONObject scanUrl(String rawUrl, List<String[]> pivots, boolean useTor) throws Exception {
        String clean = rawUrl.replaceAll("([?&])(utm_[^=&]*|fbclid|gclid|yclid|mc_[^=&]*|si)=[^&]*", "$1")
                .replaceAll("[?&]+$", "").replace("?&", "?");
        JSONArray chain = traceRedirects(clean, useTor);
        HttpResp r = httpGet(clean, 11000, false, 65536, useTor);
        Matcher tm = Pattern.compile("<title[^>]*>(.*?)</title>", Pattern.CASE_INSENSITIVE | Pattern.DOTALL).matcher(r.body);
        String title = tm.find() ? tm.group(1).replaceAll("\\s+", " ").trim() : "";
        String host = "";
        try { host = new URL(r.finalUrl).getHost(); } catch (Exception ignored) {}
        if (host != null && !host.isEmpty()) pivots.add(new String[]{"domain", host.toLowerCase(Locale.US)});

        JSONObject res = new JSONObject();
        res.put("type", "url");
        res.put("target", rawUrl);
        res.put("clean_url", clean);
        res.put("final_url", r.finalUrl);
        res.put("status", r.status);
        res.put("title", title);
        res.put("redirect_chain", chain);

        JSONArray links = new JSONArray();
        links.put(mkLink("Wayback", "https://web.archive.org/web/*/" + enc(r.finalUrl)));
        links.put(mkLink("Archive.ph", "https://archive.ph/" + enc(r.finalUrl)));
        links.put(mkLink("VirusTotal", "https://www.virustotal.com/gui/search/" + enc(r.finalUrl)));
        links.put(mkLink("URLScan", "https://urlscan.io/search/#" + enc(r.finalUrl)));
        res.put("links", links);
        return res;
    }

    private static JSONObject scanText(String text) throws Exception {
        String q = enc("\"" + text + "\"");
        JSONObject res = new JSONObject();
        res.put("type", "text");
        res.put("target", text);
        JSONArray links = new JSONArray();
        addSearchEngineLinks(links, text);
        links.put(mkLink("Docs/PDF", "https://www.google.com/search?q=" + q + "+filetype:pdf+OR+filetype:docx+OR+filetype:xlsx"));
        links.put(mkLink("Social Dork", "https://www.google.com/search?q=" + q + "+site:vk.com+OR+site:t.me+OR+site:linkedin.com+OR+site:github.com"));
        links.put(mkLink("Pastes Dork", "https://www.google.com/search?q=" + q + "+site:pastebin.com+OR+site:github.com+OR+site:gist.github.com"));
        links.put(mkLink("ФССП", "https://fssp.gov.ru/iss/ip"));
        links.put(mkLink("ФНС Бизнес", "https://pb.nalog.ru/search.html#quick-search?query=" + enc(text)));
        links.put(mkLink("Федресурс", "https://bankrot.fedresurs.ru/bankrupts?searchString=" + enc(text)));
        links.put(mkLink("Rusprofile", "https://www.rusprofile.ru/search?query=" + enc(text)));
        links.put(mkLink("СудАкт", "https://yandex.ru/search/?text=site:sudact.ru+" + q));
        res.put("links", links);
        return res;
    }

    public static JSONArray runInvestigation(List<String> targets, boolean pivot, boolean useTor, JSONObject apiKeys) throws Exception {
        JSONArray results = new JSONArray();
        Set<String> seen = new HashSet<>();
        ArrayDeque<Object[]> queue = new ArrayDeque<>();
        for (String raw : targets) {
            if (raw == null || raw.trim().isEmpty()) continue;
            String[] c = classify(raw);
            String key = c[0] + ":" + c[1];
            if (seen.add(key)) queue.add(new Object[]{c[0], c[1], 0});
        }
        while (!queue.isEmpty()) {
            Object[] cur = queue.poll();
            String type = (String) cur[0], val = (String) cur[1];
            int depth = (Integer) cur[2];
            List<String[]> nextPivots = new ArrayList<>();
            JSONObject r;
            if ("ip".equals(type)) r = scanIp(val, useTor, apiKeys);
            else if ("asn".equals(type)) r = scanAsn(val, useTor);
            else if ("mac".equals(type)) r = scanMac(val, useTor);
            else if ("phone".equals(type)) r = scanPhone(val, useTor, apiKeys);
            else if ("crypto".equals(type)) r = scanCrypto(val, useTor);
            else if ("domain".equals(type)) r = scanDomain(val, nextPivots, useTor, apiKeys);
            else if ("username".equals(type)) r = scanUsername(val, nextPivots, useTor, apiKeys);
            else if ("email".equals(type)) r = scanEmail(val, nextPivots, useTor);
            else if ("url".equals(type)) r = scanUrl(val, nextPivots, useTor);
            else r = scanText(val);
            r.put("depth", depth);
            results.put(r);
            if (pivot && depth == 0) {
                int added = 0;
                for (String[] p : nextPivots) {
                    if (added >= 3) break;
                    String key = p[0] + ":" + p[1];
                    if (seen.add(key)) {
                        queue.add(new Object[]{p[0], p[1], 1});
                        added++;
                    }
                }
            }
        }
        return results;
    }

    private static final int[] TOP_PORTS = {21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 587, 993, 995, 1433, 3306, 3389, 5432, 6379, 8080, 8443};

    private static JSONArray scanTopPorts(String host) {
        JSONArray open = new JSONArray();
        ExecutorService ex = Executors.newFixedThreadPool(20);
        List<Future<JSONObject>> futs = new ArrayList<>();
        for (int port : TOP_PORTS) {
            futs.add(ex.submit(() -> {
                try (Socket sock = new Socket()) {
                    sock.connect(new InetSocketAddress(host, port), 1600);
                    sock.setSoTimeout(1200);
                    String banner = "";
                    try {
                        if (port == 80 || port == 8080) {
                            sock.getOutputStream().write(("HEAD / HTTP/1.0\r\nHost: " + host + "\r\n\r\n").getBytes(StandardCharsets.US_ASCII));
                        }
                        byte[] buf = new byte[256];
                        int n = sock.getInputStream().read(buf);
                        if (n > 0) {
                            banner = new String(buf, 0, n, StandardCharsets.UTF_8)
                                    .replaceAll("[\\r\\n]+", " ").replaceAll("[^\\x20-\\x7E]", "").trim();
                            if (banner.length() > 70) banner = banner.substring(0, 70);
                        }
                    } catch (Exception ignored) {}
                    JSONObject o = new JSONObject();
                    o.put("port", port);
                    if (!banner.isEmpty()) o.put("banner", banner);
                    return o;
                } catch (Exception e) {
                    return null;
                }
            }));
        }
        for (Future<JSONObject> f : futs) {
            try {
                JSONObject o = f.get();
                if (o != null) open.put(o);
            } catch (Exception ignored) {}
        }
        ex.shutdown();
        return open;
    }

    private static JSONArray checkLiveSubdomains(String domain, boolean useTor) {
        JSONArray live = new JSONArray();
        TreeSet<String> cands = new TreeSet<>();
        JSONArray crt = httpJsonArr("https://crt.sh/?q=%25." + enc(domain) + "&output=json", 11000, useTor);
        if (crt != null) {
            for (int i = 0; i < crt.length(); i++) {
                JSONObject row = crt.optJSONObject(i);
                if (row == null) continue;
                for (String ln : row.optString("name_value", "").split("\n")) {
                    ln = ln.trim().toLowerCase(Locale.US);
                    if (ln.startsWith("*.")) ln = ln.substring(2);
                    if (ln.endsWith(domain) && !ln.equals(domain) && !ln.contains(" ")) cands.add(ln);
                    if (cands.size() >= 18) break;
                }
                if (cands.size() >= 18) break;
            }
        }
        if (cands.isEmpty()) return live;
        ExecutorService ex = Executors.newFixedThreadPool(10);
        List<Future<String>> futs = new ArrayList<>();
        for (String sub : cands) {
            futs.add(ex.submit(() -> {
                HttpResp r = httpGet("https://" + sub, 5000, false, 1024, useTor);
                if (r.status > 0) return sub + " (HTTP " + r.status + ")";
                HttpResp r2 = httpGet("http://" + sub, 4000, false, 1024, useTor);
                if (r2.status > 0) return sub + " (HTTP " + r2.status + ")";
                return null;
            }));
        }
        for (Future<String> f : futs) {
            try {
                String s = f.get();
                if (s != null) live.put(s);
            } catch (Exception ignored) {}
        }
        ex.shutdown();
        return live;
    }

    // === WHITE-HAT PASSIVE + OPTIONAL ACTIVE WEB & DNS SECURITY AUDITOR ===
    public static JSONObject runSecurityAudit(String rawTarget, boolean useTor, boolean doPorts, boolean doSubs) throws Exception {
        String s = rawTarget.trim();
        String urlStr = s.matches("(?i)^https?://.*") ? s : "https://" + s;
        URL u = new URL(urlStr);
        String domain = u.getHost().toLowerCase(Locale.US);

        JSONObject res = new JSONObject();
        res.put("domain", domain);
        res.put("url", urlStr);

        // 1. Fetch main page + all response headers
        HttpURLConnection conn = null;
        int status = 0;
        String finalUrl = urlStr;
        String body = "";
        Map<String, String> hdrs = new HashMap<>();
        List<String> cookies = new ArrayList<>();
        try {
            if (useTor) {
                Proxy proxy = new Proxy(Proxy.Type.SOCKS, new InetSocketAddress("127.0.0.1", 9050));
                conn = (HttpURLConnection) u.openConnection(proxy);
            } else {
                conn = (HttpURLConnection) u.openConnection();
            }
            conn.setInstanceFollowRedirects(true);
            conn.setConnectTimeout(10000);
            conn.setReadTimeout(10000);
            conn.setRequestProperty("User-Agent", UA);
            status = conn.getResponseCode();
            finalUrl = conn.getURL().toString();
            Map<String, List<String>> rawMap = conn.getHeaderFields();
            if (rawMap != null) {
                for (Map.Entry<String, List<String>> e : rawMap.entrySet()) {
                    if (e.getKey() == null || e.getValue() == null || e.getValue().isEmpty()) continue;
                    String k = e.getKey().toLowerCase(Locale.US);
                    if ("set-cookie".equals(k)) cookies.addAll(e.getValue());
                    hdrs.put(k, String.join("; ", e.getValue()));
                }
            }
            InputStream is = (status >= 200 && status < 400) ? conn.getInputStream() : conn.getErrorStream();
            if (is != null) {
                ByteArrayOutputStream bos = new ByteArrayOutputStream();
                byte[] buf = new byte[8192];
                int total = 0, n;
                while ((n = is.read(buf)) != -1 && total < 131072) {
                    int take = Math.min(n, 131072 - total);
                    bos.write(buf, 0, take);
                    total += take;
                }
                body = new String(bos.toByteArray(), StandardCharsets.UTF_8);
            }
        } catch (Exception e) {
            res.put("error", e.getMessage());
        } finally {
            if (conn != null) conn.disconnect();
        }
        res.put("status", status);
        res.put("final_url", finalUrl);

        // 2. Security Headers Audit & Score
        String[][] checks = {
            {"HSTS", "strict-transport-security"},
            {"CSP", "content-security-policy"},
            {"X-Frame-Options", "x-frame-options"},
            {"X-Content-Type", "x-content-type-options"},
            {"Referrer-Policy", "referrer-policy"},
            {"Permissions-Policy", "permissions-policy"},
        };
        int score = 0;
        JSONArray hdrAudit = new JSONArray();
        for (String[] ch : checks) {
            String val = hdrs.get(ch[1]);
            boolean ok = val != null && !val.isEmpty();
            if (ok) score += 15;
            JSONObject item = new JSONObject();
            item.put("name", ch[0]);
            item.put("present", ok);
            item.put("value", ok ? (val.length() > 90 ? val.substring(0, 90) + "..." : val) : "Отсутствует");
            hdrAudit.put(item);
        }
        if (finalUrl.startsWith("https://")) score += 10;
        String grade = score >= 85 ? "A" : (score >= 70 ? "B" : (score >= 50 ? "C" : (score >= 30 ? "D" : "F")));
        res.put("grade", grade);
        res.put("score", score);
        res.put("headers_audit", hdrAudit);

        // CORS & Leaks
        JSONArray findings = new JSONArray();
        if ("*".equals(hdrs.get("access-control-allow-origin"))) findings.put("CORS Wildcard: Access-Control-Allow-Origin: *");
        if (hdrs.containsKey("server")) findings.put("Server header: " + hdrs.get("server"));
        if (hdrs.containsKey("x-powered-by")) findings.put("X-Powered-By leak: " + hdrs.get("x-powered-by"));
        if (hdrs.containsKey("x-aspnet-version")) findings.put("ASP.NET version leak: " + hdrs.get("x-aspnet-version"));
        for (String ck : cookies) {
            String low = ck.toLowerCase(Locale.US);
            String cname = ck.contains("=") ? ck.substring(0, ck.indexOf('=')) : "cookie";
            if (!low.contains("httponly") || !low.contains("secure")) {
                findings.put("Weak cookie '" + cname + "': missing " + (!low.contains("httponly") ? "HttpOnly " : "") + (!low.contains("secure") ? "Secure" : ""));
            }
        }
        res.put("findings", findings);

        // 3. Passive Tech Stack Fingerprinting
        Set<String> tech = new TreeSet<>();
        String lowBody = body.toLowerCase(Locale.US);
        String srv = hdrs.containsKey("server") ? hdrs.get("server").toLowerCase(Locale.US) : "";
        String xpb = hdrs.containsKey("x-powered-by") ? hdrs.get("x-powered-by").toLowerCase(Locale.US) : "";
        if (srv.contains("cloudflare") || hdrs.containsKey("cf-ray")) tech.add("Cloudflare");
        if (srv.contains("nginx")) tech.add("Nginx");
        if (srv.contains("apache")) tech.add("Apache");
        if (srv.contains("litespeed")) tech.add("LiteSpeed");
        if (srv.contains("openresty")) tech.add("OpenResty");
        if (xpb.contains("php")) tech.add("PHP");
        if (xpb.contains("express")) tech.add("Express.js");
        if (xpb.contains("next.js") || lowBody.contains("/_next/static")) tech.add("Next.js");
        if (lowBody.contains("wp-content") || lowBody.contains("wp-includes")) tech.add("WordPress");
        if (lowBody.contains("bitrix")) tech.add("1C-Bitrix");
        if (lowBody.contains("tilda")) tech.add("Tilda");
        if (lowBody.contains("shopify")) tech.add("Shopify");
        if (lowBody.contains("react") || lowBody.contains("__next_data__")) tech.add("React");
        if (lowBody.contains("vue") || lowBody.contains("__nuxt")) tech.add("Vue / Nuxt");
        if (lowBody.contains("gtag(") || lowBody.contains("googletagmanager")) tech.add("Google Analytics/GTM");
        if (lowBody.contains("mc.yandex.ru")) tech.add("Yandex Metrika");
        res.put("tech", new JSONArray(tech));

        // 4. Parallel Public Policy Files + DNS Security + TLS Protocol/Cipher
        ExecutorService ex = Executors.newFixedThreadPool(7);
        Future<HttpResp> fRobots = ex.submit(() -> httpGet("https://" + domain + "/robots.txt", 7000, false, 8192, useTor));
        Future<HttpResp> fSecTxt = ex.submit(() -> httpGet("https://" + domain + "/.well-known/security.txt", 7000, false, 4096, useTor));
        Future<HttpResp> fSitemap = ex.submit(() -> httpGet("https://" + domain + "/sitemap.xml", 7000, false, 2048, useTor));
        Future<JSONArray> fTxt = ex.submit(() -> dohQuery(domain, "TXT", useTor));
        Future<JSONArray> fDmarc = ex.submit(() -> dohQuery("_dmarc." + domain, "TXT", useTor));
        Future<JSONArray> fCaa = ex.submit(() -> dohQuery(domain, "CAA", useTor));
        Future<JSONObject> fTls = !useTor ? ex.submit(() -> {
            JSONObject to = inspectTlsCert(domain);
            try {
                SSLSocketFactory sf = (SSLSocketFactory) SSLSocketFactory.getDefault();
                try (SSLSocket sock = (SSLSocket) sf.createSocket()) {
                    sock.connect(new InetSocketAddress(domain, 443), 6000);
                    sock.setSoTimeout(6000);
                    sock.startHandshake();
                    to.put("protocol", sock.getSession().getProtocol());
                    to.put("cipher", sock.getSession().getCipherSuite());
                }
            } catch (Exception ignored) {}
            return to;
        }) : null;

        JSONObject pubFiles = new JSONObject();
        HttpResp rob = fRobots.get();
        if (rob.status == 200 && !rob.body.trim().isEmpty()) {
            List<String> dis = new ArrayList<>();
            for (String ln : rob.body.split("\n")) {
                if (ln.trim().toLowerCase(Locale.US).startsWith("disallow:")) dis.add(ln.trim());
                if (dis.size() >= 10) break;
            }
            pubFiles.put("robots_txt", dis.isEmpty() ? "HTTP 200 (no Disallow)" : String.join(" | ", dis));
        }
        HttpResp stxt = fSecTxt.get();
        if (stxt.status == 200 && stxt.body.toLowerCase(Locale.US).contains("contact:")) {
            pubFiles.put("security_txt", stxt.body.trim().substring(0, Math.min(250, stxt.body.trim().length())));
        }
        HttpResp smap = fSitemap.get();
        if (smap.status == 200 && smap.body.contains("<")) pubFiles.put("sitemap_xml", "Present (HTTP 200)");
        res.put("public_files", pubFiles);

        JSONObject dnsSec = new JSONObject();
        String spf = "Отсутствует (риск спуфинга)";
        JSONArray txts = fTxt.get();
        for (int i = 0; i < txts.length(); i++) {
            String t = txts.getString(i);
            if (t.toLowerCase(Locale.US).contains("v=spf1")) { spf = t; break; }
        }
        dnsSec.put("spf", spf);
        JSONArray dm = fDmarc.get();
        dnsSec.put("dmarc", dm.length() > 0 ? dm.getString(0) : "Отсутствует (нет защиты от спуфинга)");
        dnsSec.put("caa", fCaa.get());
        res.put("dns_security", dnsSec);

        if (fTls != null) res.put("tls", fTls.get());
        if (doPorts) res.put("open_ports", scanTopPorts(domain));
        if (doSubs) res.put("live_subdomains", checkLiveSubdomains(domain, useTor));
        ex.shutdown();
        return res;
    }

    // === LOCAL AI ANALYST (127.0.0.1 OpenAI-compatible LLM + Instant Offline Fallback) ===
    public static JSONObject runAiAnalysis(String reportText, String customEndpoint) throws Exception {
        JSONObject out = new JSONObject();
        String compact = reportText
                .replaceAll("https?://\\S+", "[link]")
                .replaceAll("(?m)^\\s*$\\n?", "")
                .replaceAll("[#*_`]+", "")
                .trim();
        String trimmed = compact.length() > 950 ? compact.substring(0, 950) : compact;
        String sysPrompt = "Ты — OSINT-аналитик. ЗАПРЕЩЕНО просто повторять входные данные. " +
                "Ответь строго в 3 коротких пунктах на русском:\n" +
                "1) СУТЬ: ключевой вывод из данных (инфраструктура, регион/оператор, следы).\n" +
                "2) РИСКИ: аномалии, VPN/VPS, CVE, спуфинг, одноразовые сервисы (если нет — напиши «явных нет»).\n" +
                "3) ДОРАЗВЕДКА: 3 конкретных следующих шага (что и где проверить дальше по этой цели).";

        List<String> endpoints = new ArrayList<>();
        if (customEndpoint != null && !customEndpoint.trim().isEmpty()) {
            endpoints.add(customEndpoint.trim());
        }
        endpoints.add("http://127.0.0.1:8080/v1/chat/completions");
        endpoints.add("http://127.0.0.1:11434/v1/chat/completions");
        endpoints.add("http://127.0.0.1:8081/v1/chat/completions");

        String lastErr = "";
        for (String ep : endpoints) {
            HttpURLConnection conn = null;
            try {
                URL u = new URL(ep);
                conn = (HttpURLConnection) u.openConnection();
                conn.setRequestMethod("POST");
                conn.setConnectTimeout(1500);
                conn.setReadTimeout(240000);
                conn.setDoOutput(true);
                conn.setRequestProperty("Content-Type", "application/json");

                JSONObject payload = new JSONObject();
                payload.put("model", "local-model");
                payload.put("temperature", 0.25);
                payload.put("repeat_penalty", 1.18);
                payload.put("max_tokens", 200);
                JSONArray msgs = new JSONArray();
                JSONObject m1 = new JSONObject(); m1.put("role", "system"); m1.put("content", sysPrompt); msgs.put(m1);
                JSONObject m2 = new JSONObject(); m2.put("role", "user"); m2.put("content", trimmed); msgs.put(m2);
                payload.put("messages", msgs);

                byte[] bytes = payload.toString().getBytes(StandardCharsets.UTF_8);
                conn.getOutputStream().write(bytes);

                int st = conn.getResponseCode();
                if (st == 200) {
                    ByteArrayOutputStream bos = new ByteArrayOutputStream();
                    InputStream is = conn.getInputStream();
                    byte[] buf = new byte[4096];
                    int n;
                    while ((n = is.read(buf)) != -1) bos.write(buf, 0, n);
                    JSONObject resp = new JSONObject(new String(bos.toByteArray(), StandardCharsets.UTF_8));
                    String text = resp.getJSONArray("choices").getJSONObject(0).getJSONObject("message").getString("content");
                    out.put("mode", "llm");
                    out.put("endpoint", ep);
                    out.put("analysis", text.trim());
                    return out;
                } else {
                    lastErr = "HTTP " + st;
                }
            } catch (Exception e) {
                if (ep.contains(":8080")) lastErr = e.getClass().getSimpleName() + ": " + e.getMessage();
            } finally {
                if (conn != null) conn.disconnect();
            }
        }

        // Instant zero-RAM offline analytical fallback + ready PocketPal prompt
        String low = reportText.toLowerCase(Locale.US);
        StringBuilder sb = new StringBuilder();
        sb.append("Локальный LLM-сервер (127.0.0.1:8080) недоступен")
          .append(lastErr.isEmpty() ? "" : " (" + lastErr + ")")
          .append(" — выполнен мгновенный офлайн-разбор:\n\n");
        List<String> notes = new ArrayList<>();
        if (low.contains("cve-")) notes.add("⚠️ Обнаружены известные CVE уязвимости (Shodan InternetDB) — проверь версии сервисов.");
        if (low.contains("vpn/proxy")) notes.add("🛡️ IP помечен как VPN/Proxy — реальный источник может быть скрыт.");
        if (low.contains("datacenter/vps")) notes.add("🏢 IP принадлежит дата-центру/VPS (хостинг, не домашний провайдер).");
        if (low.contains("disposable\":true") || low.contains("одноразовая")) notes.add("⚠️ Использована одноразовая почта — высокий риск фейка/бота.");
        if (low.contains("cors wildcard")) notes.add("⚠️ Найдена ошибка CORS (*) — возможна утечка данных между доменами.");
        if (low.contains("отсутствует (нет защиты от спуфинга)")) notes.add("⚠️ Нет DMARC — домен уязвим к спуфингу почты.");
        if (low.contains("github.com")) notes.add("👤 Найден GitHub — проверь публичные коммиты (часто светят реальный email и часовой пояс).");
        if (low.contains("t.me/")) notes.add("💬 Найден публичный Telegram — сверь аватар через реверс-поиск и описание профиля.");
        if (low.contains("subdomains")) notes.add("🌐 Есть субдомены в SSL-логах (crt.sh) — прогони их через вкладку Audit → Живые субдомены.");
        if (notes.isEmpty()) notes.add("✓ Явных критических флагов в отчёте не обнаружено; проверь перекрёстные ссылки и Wayback.");
        for (String n : notes) sb.append("• ").append(n).append("\n");
        sb.append("\nДля глубокого разбора через Qwen2.5-1.5B нажми кнопку «Открыть в PocketPal AI» ниже — готовый промпт уже скопируется в буфер!");

        out.put("mode", "offline");
        out.put("analysis", sb.toString());
        out.put("prompt_for_pocketpal", sysPrompt + "\n\nОТЧЁТ:\n" + trimmed);
        return out;
    }

    public static String toMarkdown(JSONArray results) {
        String ts = new SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US).format(new Date());
        StringBuilder sb = new StringBuilder("# OSINT Report (" + ts + ")\n\n");
        for (int i = 0; i < results.length(); i++) {
            JSONObject r = results.optJSONObject(i);
            if (r == null) continue;
            String type = r.optString("type", "");
            String target = r.optString("target", "");
            String tag = r.optInt("depth", 0) > 0 ? " (pivot)" : "";
            sb.append("## [").append(type.toUpperCase(Locale.US)).append("] `").append(target).append("`").append(tag).append("\n");
            if ("username".equals(type)) {
                JSONArray profs = r.optJSONArray("profiles");
                sb.append("Found **").append(profs != null ? profs.length() : 0).append("** / ").append(r.optInt("checked_sites", 0)).append(" public profiles:\n");
                if (profs != null) {
                    for (int j = 0; j < profs.length(); j++) {
                        JSONObject p = profs.optJSONObject(j);
                        sb.append("- **").append(p.optString("site")).append("**: ").append(p.optString("url")).append("\n");
                    }
                }
            } else {
                sb.append("```json\n").append(r.toString()).append("\n```\n");
            }
            sb.append("\n");
        }
        return sb.toString();
    }
}
