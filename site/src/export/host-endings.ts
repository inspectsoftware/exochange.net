const list = (endings: string) => new Set(endings.split(/\s+/));

export const hostEndings = list(
  `com net org info biz edu gov mil int onion i2p
  xyz top icu cyou cfd sbs shop site online website store club lat lol vip bet casino bond beauty
  autos boats buzz cam world today digital group agency company network systems solutions services
  support center cloud tech space fun win loan men trade party science work rest monster quest mom
  hair makeup skin pics live click link media news blog life ltd llc inc pro mobi asia dev app
  ru su cn ua by kz uz de fr nl uk eu it es pt cz sk hu ro bg gr tr ir ch at be dk se no fi lt lv ee
  ie is au nz jp kr tw hk sg th vn ph my in pk bd lk il ae sa eg za ng ke ma br ar cl co mx pe ve uy
  ca us tv cc ws pw tk ml ga cf gq nu la gg ly am fm ge az me to ai io рф`,
);

export const hostEndingsAlsoUsedInCode = list(
  `id sh py pl rs so md ps zip mov run host name page email date stream download review show open
  select now next play watch map style zone tools events data`,
);
