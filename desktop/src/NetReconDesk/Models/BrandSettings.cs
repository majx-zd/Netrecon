using System.Collections.Generic;
using System.Linq;

namespace NetReconDesk.Models;

/// <summary>Who the client report is from: shown on its cover, page headers and last page. Part of settings.json;
/// the logo is a copy next to it (see Services/Branding.cs).</summary>
public sealed class BrandSettings
{
    public const string DefaultColor = "#1F4E79";

    public string Company { get; set; } = "";
    public string Contact { get; set; } = "";
    public string Email { get; set; } = "";
    public string Phone { get; set; } = "";
    public string Website { get; set; } = "";
    public string Address { get; set; } = "";
    /// <summary>#RRGGBB, used for the cover and the headings.</summary>
    public string Color { get; set; } = DefaultColor;

    /// <summary>Contact lines that are filled in, in the order they are printed.</summary>
    public IEnumerable<string> ContactLines() =>
        new[] { Contact, Email, Phone, Website, Address }.Select(s => (s ?? "").Trim()).Where(s => s.Length > 0);
}
