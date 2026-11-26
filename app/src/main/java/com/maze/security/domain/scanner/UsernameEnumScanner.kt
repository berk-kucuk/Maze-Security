package com.maze.security.domain.scanner

import com.maze.security.domain.model.Finding
import com.maze.security.domain.model.LineStream
import com.maze.security.domain.model.ScanConfig
import com.maze.security.domain.model.ScanEvent
import com.maze.security.domain.model.Severity
import com.maze.security.domain.model.Target
import com.maze.security.domain.model.ToolType
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.flow.flowOn
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit

/** Checks whether a username exists on popular sites (Sherlock-style). Root-free HTTP. */
class UsernameEnumScanner : ScannerEngine {
    override val tool = ToolType.USERNAME_ENUM

    // site -> URL template ({} = username). "exists" when HTTP 200 (redirects off).
    private val sites = mapOf(
        // Dev / tech
        "GitHub" to "https://github.com/{}",
        "GitLab" to "https://gitlab.com/{}",
        "Bitbucket" to "https://bitbucket.org/{}/",
        "DevTo" to "https://dev.to/{}",
        "Replit" to "https://replit.com/@{}",
        "CodePen" to "https://codepen.io/{}",
        "HackerNews" to "https://news.ycombinator.com/user?id={}",
        "Keybase" to "https://keybase.io/{}",
        "DockerHub" to "https://hub.docker.com/u/{}",
        "NPM" to "https://www.npmjs.com/~{}",
        "PyPI" to "https://pypi.org/user/{}/",
        "StackOverflow" to "https://stackoverflow.com/users/{}",
        "Kaggle" to "https://www.kaggle.com/{}",
        "HackerOne" to "https://hackerone.com/{}",
        "Bugcrowd" to "https://bugcrowd.com/{}",
        "TryHackMe" to "https://tryhackme.com/p/{}",
        "Exploit-DB" to "https://www.exploit-db.com/?author={}",
        "Launchpad" to "https://launchpad.net/~{}",
        "AUR" to "https://aur.archlinux.org/account/{}",
        // Social
        "X/Twitter" to "https://x.com/{}",
        "Instagram" to "https://www.instagram.com/{}/",
        "Reddit" to "https://www.reddit.com/user/{}",
        "TikTok" to "https://www.tiktok.com/@{}",
        "Telegram" to "https://t.me/{}",
        "Pinterest" to "https://www.pinterest.com/{}/",
        "Tumblr" to "https://{}.tumblr.com",
        "Mastodon" to "https://mastodon.social/@{}",
        "Threads" to "https://www.threads.net/@{}",
        "VK" to "https://vk.com/{}",
        "Flickr" to "https://www.flickr.com/people/{}",
        "About.me" to "https://about.me/{}",
        "Gravatar" to "https://gravatar.com/{}",
        "Linktree" to "https://linktr.ee/{}",
        "ProductHunt" to "https://www.producthunt.com/@{}",
        // Media / streaming
        "Twitch" to "https://www.twitch.tv/{}",
        "YouTube" to "https://www.youtube.com/@{}",
        "SoundCloud" to "https://soundcloud.com/{}",
        "Spotify" to "https://open.spotify.com/user/{}",
        "Vimeo" to "https://vimeo.com/{}",
        "Bandcamp" to "https://{}.bandcamp.com",
        "Last.fm" to "https://www.last.fm/user/{}",
        "Mixcloud" to "https://www.mixcloud.com/{}/",
        "Dailymotion" to "https://www.dailymotion.com/{}",
        "Patreon" to "https://www.patreon.com/{}",
        "Ko-fi" to "https://ko-fi.com/{}",
        // Gaming
        "Steam" to "https://steamcommunity.com/id/{}",
        "Xbox" to "https://account.xbox.com/en-us/profile?gamertag={}",
        "Chess.com" to "https://www.chess.com/member/{}",
        "Lichess" to "https://lichess.org/@/{}",
        "Roblox" to "https://www.roblox.com/user.aspx?username={}",
        "itch.io" to "https://{}.itch.io",
        "SpeedrunCom" to "https://www.speedrun.com/user/{}",
        // Creative / design / writing
        "Medium" to "https://medium.com/@{}",
        "Dribbble" to "https://dribbble.com/{}",
        "Behance" to "https://www.behance.net/{}",
        "DeviantArt" to "https://www.deviantart.com/{}",
        "ArtStation" to "https://www.artstation.com/{}",
        "500px" to "https://500px.com/p/{}",
        "Wattpad" to "https://www.wattpad.com/user/{}",
        "Goodreads" to "https://www.goodreads.com/{}",
        "Letterboxd" to "https://letterboxd.com/{}/",
        "Giphy" to "https://giphy.com/{}",
        "Imgur" to "https://imgur.com/user/{}",
        // Marketplaces / misc
        "Ebay" to "https://www.ebay.com/usr/{}",
        "Fiverr" to "https://www.fiverr.com/{}",
        "Gumroad" to "https://{}.gumroad.com",
        "Trello" to "https://trello.com/{}",
        "Pastebin" to "https://pastebin.com/u/{}",
        "Wordpress" to "https://{}.wordpress.com",
        "Blogspot" to "https://{}.blogspot.com",
        "Slack" to "https://{}.slack.com"
    )

    override fun run(target: Target, config: ScanConfig): Flow<ScanEvent> = flow {
        val start = System.currentTimeMillis()
        emit(ScanEvent.Started)
        val user = target.hostForTools.trim()
        if (user.isEmpty() || user.contains(' ')) { emit(ScanEvent.Failed("Enter a single username.")); return@flow }
        emit(ScanEvent.Line("Searching '${user}' across ${sites.size} sites…", LineStream.SYSTEM))

        val results = Channel<Triple<String, Boolean, String>>(Channel.UNLIMITED)
        coroutineScope {
            val gate = Semaphore(8)
            val jobs = sites.map { (site, tpl) ->
                launch(Dispatchers.IO) {
                    gate.withPermit {
                        val url = tpl.replace("{}", user)
                        val res = ReconHttp.get(url, method = "GET", followRedirects = false, readBody = false, timeoutMs = 7000)
                        val exists = res?.code == 200
                        results.send(Triple(site, exists, url))
                    }
                }
            }
            launch { jobs.forEach { it.join() }; results.close() }

            var hits = 0
            for ((site, exists, url) in results) {
                if (exists) {
                    hits++
                    emit(ScanEvent.Line("[+] $site: $url", LineStream.STDERR))
                    emit(ScanEvent.FindingFound(Finding(tool.id, "Found on $site", url, Severity.INFO)))
                } else {
                    emit(ScanEvent.Line("[-] $site", LineStream.STDOUT))
                }
            }
            emit(ScanEvent.Line("Done: $hits hit(s) for '$user'.", LineStream.SYSTEM))
        }
        emit(ScanEvent.Completed(0, System.currentTimeMillis() - start))
    }.flowOn(Dispatchers.IO)
}
