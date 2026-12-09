using Documenter, DocumenterVitepress
using ADSClient

DocMeta.setdocmeta!(ADSClient, :DocTestSetup, :(using ADSClient); recursive = true)

makedocs(;
    modules = [ADSClient],
    authors = "Justin",
    sitename = "ADSClient.jl",
    checkdocs = :public,
    format = DocumenterVitepress.MarkdownVitepress(
        repo = "github.com/jusack/ADSClient.jl",
        devbranch = "main",
        devurl = "dev",
        deploy_url = "https://jusack.github.io/ADSClient.jl",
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
    repo = "github.com/jusack/ADSClient.jl",
    target = joinpath(@__DIR__, "build"),
    branch = "gh-pages",
    devbranch = "main",
    push_preview = true,
)
