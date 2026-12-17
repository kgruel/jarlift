from __future__ import annotations

from hypothesis import strategies as st

from jarlift import Cookie
from jarlift._jar import FORBIDDEN_CHARACTERS

DOMAIN = "example.com"
INSIDE = ["example.com", "www.example.com", "a.www.example.com", "api.example.com"]
NEAR_MISS_HOSTS = ["com", "example.org", "notexample.com", "wwwexample.com", "b.api.example.com"]
REQUEST_HOSTS = [*INSIDE, *NEAR_MISS_HOSTS]
PATHS = ["/", "/a", "/a/", "/a/b", "/ab", "/b", "/a/b/c"]
LEAK_MARKER = "s3cr3t-"

names = st.from_regex(r"[A-Za-z0-9_.-]{1,10}", fullmatch=True)
values = st.text(alphabet=st.characters(min_codepoint=0x21, max_codepoint=0x7E, exclude_characters=";"), max_size=12)
marked_values = values.map(lambda v: LEAK_MARKER + v)
expiries = st.one_of(st.none(), st.integers(min_value=1_000_000_000, max_value=3_000_000_000))


@st.composite
def mixed_case_hosts(draw: st.DrawFn) -> str:
    host = draw(st.sampled_from(INSIDE))
    upper = draw(st.lists(st.booleans(), min_size=len(host), max_size=len(host)))
    dot = "." if draw(st.booleans()) else ""
    return dot + "".join(c.upper() if u else c for c, u in zip(host, upper, strict=True))


any_text = st.text(st.characters(exclude_categories=["Cs"], exclude_characters=FORBIDDEN_CHARACTERS), max_size=12)


@st.composite
def cookies(
    draw: st.DrawFn,
    hosts: list[str] = INSIDE,
    names: st.SearchStrategy[str] = names,
    values: st.SearchStrategy[str] = marked_values,
    expiries: st.SearchStrategy[int | None] = expiries,
) -> Cookie:
    return Cookie(
        name=draw(names),
        value=draw(values),
        domain=draw(st.sampled_from(hosts)),
        host_only=draw(st.booleans()),
        path=draw(st.sampled_from(PATHS)),
        secure=draw(st.booleans()),
        expires=draw(expiries),
    )
