using System.Text.Json.Nodes;

namespace Soar.Core.Cards;

/// <summary>
/// Minimal Adaptive Card 1.4 builder. Trusted labels (written by the kit) can use TextBlock; anything from
/// an incident, Graph or Defender goes through <see cref="Text"/> or <see cref="Fact"/>, which use
/// RichTextBlock TextRuns (no markdown) and <see cref="CardText.Safe"/>.
/// </summary>
public sealed class AdaptiveCardBuilder
{
    public const string Version = "1.4";

    private readonly JsonArray _body = [];
    private readonly JsonArray _actions = [];

    /// <summary>Number of actions added so far (Teams allows at most 6).</summary>
    public int ActionCount => _actions.Count;

    /// <summary>A heading the kit wrote. Never pass untrusted text here.</summary>
    public AdaptiveCardBuilder Heading(string trustedText, string color = "Default", string size = "Medium")
    {
        _body.Add(new JsonObject
        {
            ["type"] = "TextBlock",
            ["text"] = trustedText,
            ["weight"] = "Bolder",
            ["size"] = size,
            ["color"] = color,
            ["wrap"] = true,
        });
        return this;
    }

    /// <summary>Untrusted text as a plain TextRun.</summary>
    public AdaptiveCardBuilder Text(string? untrusted, bool subtle = false, string color = "Default", int max = 500)
    {
        _body.Add(Rich(untrusted, subtle, color, max));
        return this;
    }

    /// <summary>A label (trusted) and a value (untrusted) side by side.</summary>
    public AdaptiveCardBuilder Fact(string trustedLabel, string? untrustedValue, int max = 300)
    {
        if (string.IsNullOrWhiteSpace(untrustedValue))
        {
            return this;
        }

        _body.Add(new JsonObject
        {
            ["type"] = "ColumnSet",
            ["spacing"] = "None",
            ["columns"] = new JsonArray
            {
                new JsonObject
                {
                    ["type"] = "Column",
                    ["width"] = "120px",
                    ["items"] = new JsonArray { new JsonObject { ["type"] = "TextBlock", ["text"] = trustedLabel, ["weight"] = "Bolder", ["wrap"] = true } },
                },
                new JsonObject
                {
                    ["type"] = "Column",
                    ["width"] = "stretch",
                    ["items"] = new JsonArray { Rich(untrustedValue, false, "Default", max) },
                },
            },
        });
        return this;
    }

    /// <summary>A bulleted list of untrusted lines, capped.</summary>
    public AdaptiveCardBuilder List(IEnumerable<string> untrustedLines, int maxItems = 15, int maxLength = 300)
    {
        ArgumentNullException.ThrowIfNull(untrustedLines);
        var cap = Math.Max(0, maxItems);
        var lines = untrustedLines.ToList();
        foreach (var line in lines.Take(cap))
        {
            _body.Add(Rich("• " + line, false, "Default", maxLength));
        }

        if (lines.Count > cap)
        {
            _body.Add(Rich($"… and {lines.Count - cap} more", true, "Default", 100));
        }

        return this;
    }

    /// <summary>A comment box. The approval contract requires the id <c>comment</c>.</summary>
    public AdaptiveCardBuilder CommentInput(string id = "comment")
    {
        _body.Add(new JsonObject
        {
            ["type"] = "Input.Text",
            ["id"] = id,
            ["placeholder"] = "Comment (optional)",
            ["isMultiline"] = true,
            ["maxLength"] = 500,
        });
        return this;
    }

    public AdaptiveCardBuilder Submit(string title, JsonObject data, string style = "default")
    {
        ArgumentNullException.ThrowIfNull(data);
        _actions.Add(new JsonObject { ["type"] = "Action.Submit", ["title"] = title, ["style"] = style, ["data"] = data.DeepClone() });
        return this;
    }

    /// <summary>Adds a link button only when the URL is https on a Microsoft portal host.</summary>
    public AdaptiveCardBuilder OpenUrl(string title, string? url)
    {
        if (CardText.IsSafeLink(url))
        {
            _actions.Add(new JsonObject { ["type"] = "Action.OpenUrl", ["title"] = title, ["url"] = url });
        }

        return this;
    }

    public JsonObject Build(bool fullWidth = true)
    {
        var card = new JsonObject
        {
            ["$schema"] = "http://adaptivecards.io/schemas/adaptive-card.json",
            ["type"] = "AdaptiveCard",
            ["version"] = Version,
            ["body"] = _body.DeepClone(),
        };
        if (_actions.Count > 0)
        {
            card["actions"] = _actions.DeepClone();
        }

        if (fullWidth)
        {
            card["msteams"] = new JsonObject { ["width"] = "Full" };
        }

        return card;
    }

    private static JsonObject Rich(string? untrusted, bool subtle, string color, int max) => new()
    {
        ["type"] = "RichTextBlock",
        ["inlines"] = new JsonArray
        {
            new JsonObject
            {
                ["type"] = "TextRun",
                ["text"] = CardText.Safe(untrusted, max),
                ["isSubtle"] = subtle,
                ["color"] = color,
            },
        },
    };
}
