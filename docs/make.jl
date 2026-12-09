using Documenter, DocumenterVitepress
using BeckhoffADS

DocMeta.setdocmeta!(BeckhoffADS, :DocTestSetup, :(using BeckhoffADS); recursive = true)

makedocs(;
    modules = [BeckhoffADS],
    authors = "Justin",
    sitename = "BeckhoffADS.jl",
    checkdocs = :public,
    format = DocumenterVitepress.MarkdownVitepress(
        repo = "github.com/jusack/BeckhoffADS.jl",
        devbranch = "main",
        devurl = "dev",
        deploy_url = "https://jusack.github.io/BeckhoffADS.jl",
    ),
    pages = [
        "Home" => "index.md",
        "Getting started" => "getting_started.md",
        "Manual" => [
            "Connections" => "connections.md",
            "Reading and writing" => "access.md",
            "Bulk access" => "bulk.md",
            "Structs, enums and aliases" => "structs.md",
            "Notifications" => "notifications.md",
            "Errors" => "errors.md",
            "Testing against a controller" => "hardware.md",
        ],
        "API reference" => "api.md",
    ],
)

DocumenterVitepress.deploydocs(;
    repo = "github.com/jusack/BeckhoffADS.jl",
    target = joinpath(@__DIR__, "build"),
    branch = "gh-pages",
    devbranch = "main",
    push_preview = true,
)
