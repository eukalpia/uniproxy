-- wrk: ротация Host по сайтам site1.test..siteN.test.
-- Переменные окружения (задаёт run.sh через docker compose exec -e):
--   SITES    число сайтов (1 или 500)
--   REQ_PATH путь запроса (/ или /64k)
-- Запросы собираются один раз в init(), request() только выбирает готовую строку.
local sites = tonumber(os.getenv("SITES") or "1")
local path = os.getenv("REQ_PATH") or "/"
local reqs = {}
local counter = 0

function init(args)
  for i = 1, sites do
    reqs[i] = wrk.format("GET", path, { ["Host"] = "site" .. i .. ".test" })
  end
end

function request()
  counter = counter + 1
  return reqs[(counter % sites) + 1]
end
