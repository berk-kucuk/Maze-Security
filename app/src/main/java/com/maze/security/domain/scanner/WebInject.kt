package com.maze.security.domain.scanner

import java.net.URLEncoder

/** Helpers for the active URL-parameter injection testers (XSS/SQLi/CMDi). */
internal object WebInject {

    data class Parsed(val base: String, val path: String, val params: List<Pair<String, String>>)

    /** Normalise a user target into a scheme://host/path + query-parameter list. */
    fun parse(target: String): Parsed {
        val url = if (target.startsWith("http")) target else "https://$target"
        val q = url.substringAfter('?', "")
        val withoutQuery = url.substringBefore('?')
        val params = if (q.isEmpty()) emptyList() else q.split('&').mapNotNull {
            val k = it.substringBefore('=')
            if (k.isEmpty()) null else k to it.substringAfter('=', "")
        }
        return Parsed(url, withoutQuery, params)
    }

    /** Rebuild the URL replacing one parameter's value with [payload] (URL-encoded). */
    fun withParam(p: Parsed, index: Int, payload: String): String {
        val enc = URLEncoder.encode(payload, "UTF-8")
        val q = p.params.mapIndexed { i, (k, v) ->
            "$k=" + if (i == index) enc else URLEncoder.encode(v, "UTF-8")
        }.joinToString("&")
        return "${p.path}?$q"
    }

    /** When the target has no params, append a synthetic one to probe. */
    fun withSynthetic(p: Parsed, name: String, payload: String): String {
        val enc = URLEncoder.encode(payload, "UTF-8")
        return "${p.path}?$name=$enc"
    }
}
