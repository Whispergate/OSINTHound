"""Platform registry for username enumeration.

Each entry: name, profile URL template ({u} is the username), and optional
markers: lowercase body strings that indicate an ABSENT profile when the site
answers 200 with a "not found" page (common on sites that always answer 200).
Classification defaults: 404/410 absent, 403/429 blocked, 200 without markers
present, everything else inconclusive.

Curated by hand from the Sherlock/maigret community lists plus each site's
observed behavior. Sites change; the classifier degrades gracefully to
inconclusive, so a stale marker can only lose a hit, never invent one
(Bazzell's expiry rule). Re-verify markers when a platform misbehaves.
"""

from __future__ import annotations

P = dict

PLATFORMS: list[dict] = [
    # -- development --------------------------------------------------------
    P(name="github", url="https://github.com/{u}"),
    P(name="gitlab", url="https://gitlab.com/{u}"),
    P(name="bitbucket", url="https://bitbucket.org/{u}"),
    P(name="codeberg", url="https://codeberg.org/{u}"),
    P(name="sourceforge", url="https://sourceforge.net/u/{u}/profile"),
    P(name="npm", url="https://www.npmjs.com/~{u}",
      markers=["page not found"]),
    P(name="pypi", url="https://pypi.org/user/{u}"),
    P(name="rubygems", url="https://rubygems.org/profiles/{u}"),
    P(name="crates", url="https://crates.io/users/{u}"),
    P(name="dockerhub", url="https://hub.docker.com/u/{u}"),
    P(name="replit", url="https://replit.com/@{u}"),
    P(name="codepen", url="https://codepen.io/{u}"),
    P(name="codesandbox", url="https://codesandbox.io/u/{u}"),
    P(name="huggingface", url="https://huggingface.co/{u}"),
    P(name="kaggle", url="https://www.kaggle.com/{u}"),
    P(name="leetcode", url="https://leetcode.com/{u}/"),
    P(name="hackerrank", url="https://www.hackerrank.com/profile/{u}"),
    P(name="codewars", url="https://www.codewars.com/users/{u}"),
    P(name="codeforces", url="https://codeforces.com/profile/{u}"),
    P(name="atcoder", url="https://atcoder.jp/users/{u}"),
    P(name="topcoder", url="https://www.topcoder.com/members/{u}"),
    P(name="exercism", url="https://exercism.org/profiles/{u}"),
    P(name="stackoverflow", url="https://stackoverflow.com/users/{u}"),
    P(name="devto", url="https://dev.to/{u}"),
    P(name="hackthebox", url="https://forum.hackthebox.com/u/{u}"),
    P(name="tryhackme", url="https://tryhackme.com/p/{u}"),
    P(name="rootme", url="https://www.root-me.org/{u}"),
    P(name="hackerone", url="https://hackerone.com/{u}"),
    P(name="bugcrowd", url="https://bugcrowd.com/{u}"),
    P(name="gists", url="https://gist.github.com/{u}"),
    # -- social, western ----------------------------------------------------
    P(name="reddit", url="https://www.reddit.com/user/{u}/",
      markers=["sorry, nobody on reddit goes by that name"]),
    P(name="twitter", url="https://x.com/{u}"),
    P(name="facebook", url="https://www.facebook.com/{u}"),
    P(name="instagram", url="https://www.instagram.com/{u}/",
      markers=["sorry, this page isn't available"]),
    P(name="threads", url="https://www.threads.net/@{u}"),
    P(name="tiktok", url="https://www.tiktok.com/@{u}"),
    P(name="twitch", url="https://www.twitch.tv/{u}"),
    P(name="youtube", url="https://www.youtube.com/@{u}"),
    P(name="bluesky", url="https://bsky.app/profile/{u}"),
    P(name="mastodon", url="https://mastodon.social/@{u}"),
    P(name="pixelfed", url="https://pixelfed.social/{u}"),
    P(name="vk", url="https://vk.com/{u}"),
    P(name="ok_ru", url="https://ok.ru/{u}"),
    P(name="gab", url="https://gab.com/{u}"),
    P(name="truthsocial", url="https://truthsocial.com/@{u}"),
    P(name="gettr", url="https://gettr.com/user/{u}"),
    P(name="keybase", url="https://keybase.io/{u}"),
    P(name="linktr", url="https://linktr.ee/{u}"),
    P(name="biolink", url="https://bio.link/{u}"),
    P(name="beacons", url="https://beacons.ai/{u}"),
    P(name="soloto", url="https://solo.to/{u}"),
    P(name="bento", url="https://bento.me/{u}"),
    P(name="aboutme", url="https://about.me/{u}"),
    P(name="gravatar", url="https://en.gravatar.com/{u}"),
    # -- blogs and writing ---------------------------------------------------
    P(name="medium", url="https://medium.com/@{u}"),
    P(name="substack", url="https://{u}.substack.com"),
    P(name="wordpress", url="https://{u}.wordpress.com"),
    P(name="blogger", url="https://{u}.blogspot.com"),
    P(name="tumblr", url="https://{u}.tumblr.com"),
    P(name="carrd", url="https://{u}.carrd.co"),
    P(name="notion", url="https://{u}.notion.site"),
    P(name="deviantart", url="https://www.deviantart.com/{u}"),
    P(name="artstation", url="https://www.artstation.com/{u}"),
    P(name="behance", url="https://www.behance.net/{u}"),
    P(name="dribbble", url="https://dribbble.com/{u}"),
    P(name="500px", url="https://500px.com/p/{u}"),
    P(name="unsplash", url="https://unsplash.com/@{u}"),
    P(name="flickr", url="https://www.flickr.com/people/{u}"),
    P(name="imgur", url="https://imgur.com/user/{u}"),
    P(name="wattpad", url="https://www.wattpad.com/user/{u}"),
    P(name="ao3", url="https://archiveofourown.org/users/{u}"),
    P(name="quotev", url="https://www.quotev.com/{u}"),
    P(name="goodreads", url="https://www.goodreads.com/{u}"),
    P(name="letterboxd", url="https://letterboxd.com/{u}/"),
    P(name="myanimelist", url="https://myanimelist.net/profile/{u}"),
    P(name="anilist", url="https://anilist.co/user/{u}"),
    P(name="trakt", url="https://trakt.tv/users/{u}"),
    # -- music and audio -----------------------------------------------------
    P(name="soundcloud", url="https://soundcloud.com/{u}"),
    P(name="mixcloud", url="https://www.mixcloud.com/{u}/"),
    P(name="lastfm", url="https://www.last.fm/user/{u}"),
    P(name="bandcamp", url="https://bandcamp.com/{u}"),
    P(name="genius", url="https://genius.com/{u}"),
    P(name="audiomack", url="https://audiomack.com/{u}"),
    P(name="artistecard", url="https://www.artistecard.com/{u}"),
    # -- gaming --------------------------------------------------------------
    P(name="steam", url="https://steamcommunity.com/id/{u}",
      markers=["the specified profile could not be found"]),
    P(name="chess", url="https://www.chess.com/member/{u}"),
    P(name="lichess", url="https://lichess.org/@/{u}"),
    P(name="speedrun", url="https://www.speedrun.com/user/{u}"),
    P(name="roblox", url="https://www.roblox.com/users/profile?username={u}"),
    P(name="itchio", url="https://{u}.itch.io/"),
    P(name="gamejolt", url="https://gamejolt.com/@{u}"),
    P(name="curseforge", url="https://www.curseforge.com/members/{u}/projects"),
    P(name="spigotmc", url="https://www.spigotmc.org/members/{u}/"),
    P(name="xboxgamertag", url="https://xboxgamertag.com/search/{u}"),
    P(name="opensea", url="https://opensea.io/{u}"),
    # -- video ---------------------------------------------------------------
    P(name="vimeo", url="https://vimeo.com/{u}"),
    P(name="dailymotion", url="https://www.dailymotion.com/{u}"),
    P(name="odysee", url="https://odysee.com/@{u}"),
    P(name="rumble", url="https://rumble.com/user/{u}"),
    P(name="bitchute", url="https://www.bitchute.com/channel/{u}/"),
    P(name="bilibili", url="https://space.bilibili.com/{u}"),
    P(name="douban", url="https://www.douban.com/people/{u}/"),
    # -- commerce and funding -------------------------------------------------
    P(name="patreon", url="https://www.patreon.com/{u}"),
    P(name="kofi", url="https://ko-fi.com/{u}"),
    P(name="buymeacoffee", url="https://www.buymeacoffee.com/{u}"),
    P(name="gumroad", url="https://{u}.gumroad.com"),
    P(name="liberapay", url="https://liberapay.com/{u}"),
    P(name="opencollective", url="https://opencollective.com/{u}"),
    P(name="etsy", url="https://www.etsy.com/shop/{u}"),
    P(name="redbubble", url="https://www.redbubble.com/people/{u}/shop"),
    P(name="teepublic", url="https://www.teepublic.com/user/{u}"),
    P(name="myshopify", url="https://{u}.myshopify.com"),
    P(name="trello", url="https://trello.com/{u}"),
    # -- fitness and location -------------------------------------------------
    P(name="strava", url="https://www.strava.com/athletes/{u}"),
    P(name="tripadvisor", url="https://www.tripadvisor.com/Profile/{u}"),
    P(name="yelp", url="https://www.yelp.com/user_details?userid={u}",
      markers=["an error has occurred"]),
    P(name="foursquare", url="https://foursquare.com/{u}"),
    # -- wikis and knowledge --------------------------------------------------
    P(name="wikipedia", url="https://en.wikipedia.org/wiki/User:{u}"),
    P(name="wikimedia", url="https://commons.wikimedia.org/wiki/User:{u}"),
]


def get_platform(name: str) -> dict | None:
    name = name.lower()
    for platform in PLATFORMS:
        if platform["name"] == name:
            return platform
    return None


def names() -> list[str]:
    return [p["name"] for p in PLATFORMS]
