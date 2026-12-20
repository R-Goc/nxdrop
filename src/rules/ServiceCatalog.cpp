#include <rules/ServiceCatalog.hpp>

#include <array>
#include <cctype>
#include <format>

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

[[nodiscard]] bool iequals_ascii(std::string_view a, std::string_view b) noexcept {
  if (a.size() != b.size()) {
    return false;
  }
  for (std::size_t i = 0; i < a.size(); ++i) {
    if (std::tolower(static_cast<unsigned char>(a[i])) != std::tolower(static_cast<unsigned char>(b[i]))) {
      return false;
    }
  }
  return true;
}

[[nodiscard]] std::string_view trim_ascii(std::string_view sv) noexcept {
  while (!sv.empty() && std::isspace(static_cast<unsigned char>(sv.front())) != 0) {
    sv.remove_prefix(1);
  }
  while (!sv.empty() && std::isspace(static_cast<unsigned char>(sv.back())) != 0) {
    sv.remove_suffix(1);
  }
  return sv;
}

[[nodiscard]] bool is_ascii_digit(char c) noexcept { return c >= '0' && c <= '9'; }

[[nodiscard]] std::uint8_t day_token_mask(std::string_view token) noexcept {
  if (iequals_ascii(token, "sun")) {
    return std::uint8_t{1U << 0U};
  }
  if (iequals_ascii(token, "mon")) {
    return std::uint8_t{1U << 1U};
  }
  if (iequals_ascii(token, "tue")) {
    return std::uint8_t{1U << 2U};
  }
  if (iequals_ascii(token, "wed")) {
    return std::uint8_t{1U << 3U};
  }
  if (iequals_ascii(token, "thu")) {
    return std::uint8_t{1U << 4U};
  }
  if (iequals_ascii(token, "fri")) {
    return std::uint8_t{1U << 5U};
  }
  if (iequals_ascii(token, "sat")) {
    return std::uint8_t{1U << 6U};
  }
  if (iequals_ascii(token, "weekdays")) {
    return std::uint8_t{0x3EU};
  }
  if (iequals_ascii(token, "weekends")) {
    return std::uint8_t{0x41U};
  }
  if (iequals_ascii(token, "all")) {
    return std::uint8_t{0x7FU};
  }
  return 0U;
}

} // namespace NXDROP_TU
} // namespace

bool ServiceScheduleWindow::is_active(int wday, int minute_of_day) const noexcept {
  if (wday < 0 || wday > 6 || minute_of_day < 0 || minute_of_day >= 1440 || days_mask == 0U) {
    return false;
  }
  if (start_minute == end_minute) {
    return false;
  }
  const auto cur_bit = static_cast<std::uint8_t>(1U << static_cast<unsigned>(wday));
  if (start_minute < end_minute) {
    return (days_mask & cur_bit) != 0U && minute_of_day >= static_cast<int>(start_minute) &&
           minute_of_day < static_cast<int>(end_minute);
  }
  // Overnight wrap: start_minute..23:59 on day D, 00:00..end_minute-1 on (D + 1) % 7.
  if (minute_of_day >= static_cast<int>(start_minute)) {
    return (days_mask & cur_bit) != 0U;
  }
  if (minute_of_day < static_cast<int>(end_minute)) {
    const auto prev_bit = static_cast<std::uint8_t>(1U << static_cast<unsigned>((wday + 6) % 7));
    return (days_mask & prev_bit) != 0U;
  }
  return false;
}

std::optional<std::uint16_t> parse_schedule_time_hhmm(std::string_view text) noexcept {
  const std::string_view s = NXDROP_TU::trim_ascii(text);
  if (s.size() != 5U || s[2] != ':') {
    return std::nullopt;
  }
  if (!NXDROP_TU::is_ascii_digit(s[0]) || !NXDROP_TU::is_ascii_digit(s[1]) || !NXDROP_TU::is_ascii_digit(s[3]) ||
      !NXDROP_TU::is_ascii_digit(s[4])) {
    return std::nullopt;
  }
  const int hour = ((s[0] - '0') * 10) + (s[1] - '0');
  const int minute = ((s[3] - '0') * 10) + (s[4] - '0');
  if (hour > 24 || minute > 59 || (hour == 24 && minute != 0)) {
    return std::nullopt;
  }
  return static_cast<std::uint16_t>((hour * 60) + minute);
}

std::optional<std::uint8_t> parse_schedule_days(std::span<const std::string> days) noexcept {
  if (days.empty()) {
    return std::uint8_t{0x7FU};
  }
  std::uint8_t mask = 0U;
  for (const std::string &raw : days) {
    const std::string_view token = NXDROP_TU::trim_ascii(raw);
    const std::uint8_t bit = NXDROP_TU::day_token_mask(token);
    if (bit == 0U) {
      return std::nullopt;
    }
    mask |= bit;
  }
  return mask;
}

std::string format_schedule_time_hhmm(std::uint16_t minute) {
  const std::uint16_t clamped = (minute > 1440U) ? std::uint16_t{1440U} : minute;
  return std::format("{:02d}:{:02d}", clamped / 60U, clamped % 60U);
}

Result<ServiceScheduleWindow> parse_service_schedule_window(std::span<const std::string> days,
                                                            std::string_view start_hhmm, std::string_view end_hhmm) {
  const auto days_mask = parse_schedule_days(days);
  if (!days_mask.has_value()) {
    return std::unexpected(Error{.code = ErrorCode::InvalidArgument,
                                 .sys_errno = 0,
                                 .message = "invalid schedule day (expected sun..sat, weekdays, weekends, or all)"});
  }
  const auto start_min = parse_schedule_time_hhmm(start_hhmm);
  if (!start_min.has_value() || *start_min >= 1440U) {
    return std::unexpected(Error{
        .code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "schedule start must be HH:MM in 00:00..23:59"});
  }
  const auto end_min = parse_schedule_time_hhmm(end_hhmm);
  if (!end_min.has_value() || *end_min > 1440U) {
    return std::unexpected(Error{
        .code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "schedule end must be HH:MM in 00:00..24:00"});
  }
  if (*start_min == *end_min) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "schedule start and end must differ"});
  }
  const std::uint16_t normalized_end = (*end_min == 0U) ? std::uint16_t{1440U} : *end_min;
  return ServiceScheduleWindow{
      .days_mask = *days_mask,
      .start_minute = *start_min,
      .end_minute = normalized_end,
  };
}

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
