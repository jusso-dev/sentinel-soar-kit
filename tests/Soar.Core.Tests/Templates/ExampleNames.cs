using Soar.Core.Model;

namespace Soar.Core.Tests.Templates;

/// <summary>
/// The names somebody adds to ActionNames.cs before using the starter templates. With them, templates/action and
/// templates/enrichment build and run here, so a change to the kit can't quietly break what people copy.
/// </summary>
internal static class ExampleNames
{
    extension(ActionNames)
    {
        public static string ExampleUserAction => "example-user-action";
    }

    extension(PlaybookTypes)
    {
        public static string RespondExample => "respond-example";
    }

    extension(QuickWins)
    {
        public static string Example => "example";
    }
}
