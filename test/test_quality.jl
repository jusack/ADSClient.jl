@testitem "Aqua" tags = [:quality] begin
    using Aqua
    Aqua.test_all(BeckhoffADS)
end
