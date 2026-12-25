const SECONDS_PER_DAY: i64 = 86_400;
const DAYS_PER_ERA: i64 = 146_097;
const DAYS_FROM_ERA_START_TO_1970: i64 = 719_468;
const LATEST: i64 = 253_402_300_799;

pub fn iso_8601(unix_seconds: i64) -> Option<String> {
    if !(0..=LATEST).contains(&unix_seconds) {
        return None;
    }
    let days = unix_seconds / SECONDS_PER_DAY + DAYS_FROM_ERA_START_TO_1970;
    let era = days / DAYS_PER_ERA;
    let day_of_era = days % DAYS_PER_ERA;
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted_month = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * shifted_month + 2) / 5 + 1;
    let month = if shifted_month < 10 {
        shifted_month + 3
    } else {
        shifted_month - 9
    };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    let seconds = unix_seconds % SECONDS_PER_DAY;
    Some(format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        seconds / 3_600,
        seconds / 60 % 60,
        seconds % 60
    ))
}

pub fn unix_seconds([year, month, day]: [i64; 3], [hour, minute, second]: [i64; 3]) -> Option<i64> {
    let is_possible = (1970..=9999).contains(&year)
        && (1..=12).contains(&month)
        && (1..=31).contains(&day)
        && (0..24).contains(&hour)
        && (0..60).contains(&minute)
        && (0..=60).contains(&second);
    if !is_possible {
        return None;
    }
    let shifted_year = year - i64::from(month <= 2);
    let shifted_month = (month + 9) % 12;
    let day_of_year = (153 * shifted_month + 2) / 5 + day - 1;
    let days = 365 * shifted_year + shifted_year / 4 - shifted_year / 100
        + shifted_year / 400
        + day_of_year
        - DAYS_FROM_ERA_START_TO_1970;
    Some(days * SECONDS_PER_DAY + hour * 3_600 + minute * 60 + second)
}

#[cfg(test)]
mod tests {
    use super::{iso_8601, unix_seconds};

    #[test]
    fn formats_known_moments() {
        assert_eq!(iso_8601(0).as_deref(), Some("1970-01-01T00:00:00Z"));
        assert_eq!(
            iso_8601(951_827_696).as_deref(),
            Some("2000-02-29T12:34:56Z")
        );
        assert_eq!(
            iso_8601(1_798_675_199).as_deref(),
            Some("2026-12-30T23:59:59Z")
        );
        assert_eq!(
            iso_8601(i64::from(u32::MAX)).as_deref(),
            Some("2106-02-07T06:28:15Z")
        );
    }

    #[test]
    fn reads_calendar_dates_back() {
        for moment in [0, 951_827_696, 1_575_680_304, 1_798_675_199, 4_102_444_799] {
            let text = iso_8601(moment).expect("a moment");
            let field = |start: usize, end: usize| -> i64 { text[start..end].parse().unwrap() };
            assert_eq!(
                unix_seconds(
                    [field(0, 4), field(5, 7), field(8, 10)],
                    [field(11, 13), field(14, 16), field(17, 19)],
                ),
                Some(moment)
            );
        }
        assert_eq!(unix_seconds([2026, 13, 1], [0, 0, 0]), None);
        assert_eq!(unix_seconds([2026, 1, 1], [24, 0, 0]), None);
    }

    #[test]
    fn refuses_moments_outside_four_digit_years() {
        assert_eq!(iso_8601(-1), None);
        assert_eq!(iso_8601(i64::MAX), None);
    }
}
