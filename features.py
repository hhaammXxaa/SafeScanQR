import re
from typing import List
from urllib.parse import urlparse
import pandas as pd


SPECIAL_CHARACTERS = list('@_!#$%^&*()<>?/\|}{~:')


def count_digits(value: str) -> int:
    return sum(character.isdigit() for character in value)


def count_letters(value: str) -> int:
    return sum(character.isalpha() for character in value)


def has_ip_address(url: str) -> int:
    try:
        hostname = urlparse(url).netloc
        if not hostname:
            hostname = url
        # IPv4
        if re.match(r"^(?:\d{1,3}\.){3}\d{1,3}$", hostname):
            return 1
        # IPv6 (simplified)
        if ':' in hostname and any(c.isalpha() for c in hostname):
            return 1
        return 0
    except Exception:
        return 0


SHORTENERS = [
    'bit.ly', 'goo.gl', 'tinyurl.com', 'ow.ly', 't.co', 'is.gd', 'buff.ly', 'rebrand.ly', 'rb.gy', 'cutt.ly'
]


def uses_shortening(url: str) -> int:
    hostname = urlparse(url).netloc.lower()
    return 1 if any(short in hostname for short in SHORTENERS) else 0


def is_https(url: str) -> int:
    return 1 if urlparse(url).scheme.lower() == 'https' else 0


def is_abnormal(url: str) -> int:
    parsed = urlparse(url)
    return 1 if parsed.netloc and parsed.netloc not in url else 0


def build_feature_frame(urls: List[str]) -> pd.DataFrame:
    df = pd.DataFrame(urls, columns=['url'])
    df['url_len'] = df['url'].apply(lambda u: len(str(u)))
    # counts of selected special characters
    for character in ['-', '.', '/', '?', '=', '@', ':', '_']:
        df[f'count_{character}'] = df['url'].apply(lambda u: str(u).count(character))
    df['abnormal_url'] = df['url'].apply(is_abnormal)
    df['https'] = df['url'].apply(is_https)
    df['digits'] = df['url'].apply(count_digits)
    df['letters'] = df['url'].apply(count_letters)
    df['Shortining_Service'] = df['url'].apply(uses_shortening)
    df['having_ip_address'] = df['url'].apply(has_ip_address)
    return df


