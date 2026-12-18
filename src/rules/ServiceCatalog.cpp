#include <rules/ServiceCatalog.hpp>

#include <array>

namespace nxdrop {
namespace {
namespace NXDROP_TU {

constexpr std::array<std::string_view, 7> kYoutubeRules = {
    "||youtube.com^",
    "||youtu.be^",
    "||ytimg.com^",
    "||googlevideo.com^",
    "||youtube-nocookie.com^",
    "||yt3.ggpht.com^",
    "||youtubei.googleapis.com^",
};
constexpr std::array<std::string_view, 6> kTiktokRules = {
    "||tiktok.com^", "||tiktokcdn.com^", "||tiktokv.com^", "||musical.ly^", "||byteoversea.com^", "||ibytedtos.com^",
};
constexpr std::array<std::string_view, 3> kInstagramRules = {
    "||instagram.com^",
    "||cdninstagram.com^",
    "||ig.me^",
};
constexpr std::array<std::string_view, 6> kFacebookRules = {
    "||facebook.com^", "||fbcdn.net^", "||fbsbx.com^", "||fb.com^", "||fb.me^", "||messenger.com^",
};
constexpr std::array<std::string_view, 4> kTwitterRules = {
    "||twitter.com^",
    "||x.com^",
    "||twimg.com^",
    "||t.co^",
};
constexpr std::array<std::string_view, 5> kDiscordRules = {
    "||discord.com^", "||discordapp.com^", "||discordapp.net^", "||discord.gg^", "||discord.media^",
};
constexpr std::array<std::string_view, 5> kRedditRules = {
    "||reddit.com^", "||redd.it^", "||redditmedia.com^", "||redditstatic.com^", "||reddituploads.com^",
};
constexpr std::array<std::string_view, 3> kTwitchRules = {
    "||twitch.tv^",
    "||ttvnw.net^",
    "||jtvnw.net^",
};
constexpr std::array<std::string_view, 5> kNetflixRules = {
    "||netflix.com^", "||nflxvideo.net^", "||nflximg.net^", "||nflxso.net^", "||nflxext.com^",
};
constexpr std::array<std::string_view, 3> kRobloxRules = {
    "||roblox.com^",
    "||rbxcdn.com^",
    "||robloxlabs.com^",
};
constexpr std::array<std::string_view, 4> kSnapchatRules = {
    "||snapchat.com^",
    "||sc-cdn.net^",
    "||snap-dev.net^",
    "||snapkit.co^",
};
constexpr std::array<std::string_view, 2> kWhatsappRules = {
    "||whatsapp.com^",
    "||whatsapp.net^",
};
constexpr std::array<std::string_view, 4> kTelegramRules = {
    "||telegram.org^",
    "||t.me^",
    "||telegram.me^",
    "||tdesktop.com^",
};
constexpr std::array<std::string_view, 6> kSteamRules = {
    "||steampowered.com^", "||steamcommunity.com^", "||steamstatic.com^",
    "||steamcontent.com^", "||steamgames.com^",     "||s.team^",
};
constexpr std::array<std::string_view, 4> kEpicGamesRules = {
    "||epicgames.com^",
    "||unrealengine.com^",
    "||fortnite.com^",
    "||epicgames.dev^",
};
constexpr std::array<std::string_view, 4> kSpotifyRules = {
    "||spotify.com^",
    "||scdn.co^",
    "||spotifycdn.com^",
    "||spotilocal.com^",
};

constexpr std::array<BlockedServiceInfo, 16> kBlockedServices = {{
    {.id = "youtube", .name = "YouTube", .category = "Video", .rules = kYoutubeRules},
    {.id = "tiktok", .name = "TikTok", .category = "Social", .rules = kTiktokRules},
    {.id = "instagram", .name = "Instagram", .category = "Social", .rules = kInstagramRules},
    {.id = "facebook", .name = "Facebook", .category = "Social", .rules = kFacebookRules},
    {.id = "twitter", .name = "X (Twitter)", .category = "Social", .rules = kTwitterRules},
    {.id = "discord", .name = "Discord", .category = "Messaging", .rules = kDiscordRules},
    {.id = "reddit", .name = "Reddit", .category = "Social", .rules = kRedditRules},
    {.id = "twitch", .name = "Twitch", .category = "Video", .rules = kTwitchRules},
    {.id = "netflix", .name = "Netflix", .category = "Video", .rules = kNetflixRules},
    {.id = "roblox", .name = "Roblox", .category = "Gaming", .rules = kRobloxRules},
    {.id = "snapchat", .name = "Snapchat", .category = "Social", .rules = kSnapchatRules},
    {.id = "whatsapp", .name = "WhatsApp", .category = "Messaging", .rules = kWhatsappRules},
    {.id = "telegram", .name = "Telegram", .category = "Messaging", .rules = kTelegramRules},
    {.id = "steam", .name = "Steam", .category = "Gaming", .rules = kSteamRules},
    {.id = "epic_games", .name = "Epic Games", .category = "Gaming", .rules = kEpicGamesRules},
    {.id = "spotify", .name = "Spotify", .category = "Music", .rules = kSpotifyRules},
}};

// Exact-domain $dnsrewrite CNAME rules keep Safe Search on Tier 1 without rewriting unrelated subdomains.
constexpr std::array<std::string_view, 2> kSafeSearchGoogleRules = {
    "google.com$dnsrewrite=NOERROR;CNAME;forcesafesearch.google.com",
    "www.google.com$dnsrewrite=NOERROR;CNAME;forcesafesearch.google.com",
};
constexpr std::array<std::string_view, 2> kSafeSearchBingRules = {
    "bing.com$dnsrewrite=NOERROR;CNAME;strict.bing.com",
    "www.bing.com$dnsrewrite=NOERROR;CNAME;strict.bing.com",
};
constexpr std::array<std::string_view, 6> kSafeSearchYoutubeRules = {
    "youtube.com$dnsrewrite=NOERROR;CNAME;restrict.youtube.com",
    "www.youtube.com$dnsrewrite=NOERROR;CNAME;restrict.youtube.com",
    "m.youtube.com$dnsrewrite=NOERROR;CNAME;restrict.youtube.com",
    "youtubei.googleapis.com$dnsrewrite=NOERROR;CNAME;restrict.youtube.com",
    "youtube.googleapis.com$dnsrewrite=NOERROR;CNAME;restrict.youtube.com",
    "www.youtube-nocookie.com$dnsrewrite=NOERROR;CNAME;restrict.youtube.com",
};
constexpr std::array<std::string_view, 2> kSafeSearchDuckDuckGoRules = {
    "duckduckgo.com$dnsrewrite=NOERROR;CNAME;safe.duckduckgo.com",
    "www.duckduckgo.com$dnsrewrite=NOERROR;CNAME;safe.duckduckgo.com",
};
constexpr std::array<std::string_view, 2> kSafeSearchPixabayRules = {
    "pixabay.com$dnsrewrite=NOERROR;CNAME;safesearch.pixabay.com",
    "www.pixabay.com$dnsrewrite=NOERROR;CNAME;safesearch.pixabay.com",
};
constexpr std::array<std::string_view, 5> kSafeSearchYandexRules = {
    "yandex.com$dnsrewrite=NOERROR;CNAME;familysearch.yandex.ru",
    "www.yandex.com$dnsrewrite=NOERROR;CNAME;familysearch.yandex.ru",
    "yandex.ru$dnsrewrite=NOERROR;CNAME;familysearch.yandex.ru",
    "www.yandex.ru$dnsrewrite=NOERROR;CNAME;familysearch.yandex.ru",
    "ya.ru$dnsrewrite=NOERROR;CNAME;familysearch.yandex.ru",
};

constexpr std::array<SafeSearchEngineInfo, 6> kSafeSearchEngines = {{
    {.id = "google", .name = "Google", .target = "forcesafesearch.google.com", .rules = kSafeSearchGoogleRules},
    {.id = "bing", .name = "Bing", .target = "strict.bing.com", .rules = kSafeSearchBingRules},
    {.id = "youtube", .name = "YouTube", .target = "restrict.youtube.com", .rules = kSafeSearchYoutubeRules},
    {.id = "duckduckgo", .name = "DuckDuckGo", .target = "safe.duckduckgo.com", .rules = kSafeSearchDuckDuckGoRules},
    {.id = "pixabay", .name = "Pixabay", .target = "safesearch.pixabay.com", .rules = kSafeSearchPixabayRules},
    {.id = "yandex", .name = "Yandex", .target = "familysearch.yandex.ru", .rules = kSafeSearchYandexRules},
}};

} // namespace NXDROP_TU
} // namespace

std::span<const BlockedServiceInfo> blocked_service_catalog() noexcept { return NXDROP_TU::kBlockedServices; }

const BlockedServiceInfo *find_blocked_service(std::string_view id) noexcept {
  for (const BlockedServiceInfo &svc : NXDROP_TU::kBlockedServices) {
    if (svc.id == id) {
      return &svc;
    }
  }
  return nullptr;
}

std::span<const SafeSearchEngineInfo> safe_search_engine_catalog() noexcept { return NXDROP_TU::kSafeSearchEngines; }

const SafeSearchEngineInfo *find_safe_search_engine(std::string_view id) noexcept {
  for (const SafeSearchEngineInfo &eng : NXDROP_TU::kSafeSearchEngines) {
    if (eng.id == id) {
      return &eng;
    }
  }
  return nullptr;
}

} // namespace nxdrop
