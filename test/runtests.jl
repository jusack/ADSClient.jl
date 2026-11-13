using TestItemRunner

# Hardware-Tests (Tag :hardware) laufen nur auf ausdrücklichen Wunsch,
# siehe test/hardware/ (kommt später).
@run_package_tests filter = ti -> !(:hardware in ti.tags)
