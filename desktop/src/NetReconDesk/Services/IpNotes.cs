using System;
using System.Collections.Generic;
using System.IO;
using System.Text.Json;

namespace NetReconDesk.Services;

public sealed class IpNote
{
    public string Text { get; set; } = "";
    public DateTime Changed { get; set; }
}

/// <summary>&lt;site&gt;\ip_notes.json: notes per address and the DHCP ranges typed by hand. They stay when a scan is deleted.</summary>
public sealed class IpNotes
{
    public int Version { get; set; } = 1;
    /// <summary>address → note</summary>
    public Dictionary<string, IpNote> Notes { get; set; } = new();
    /// <summary>subnet → "a-b, c-d"</summary>
    public Dictionary<string, string> Ranges { get; set; } = new();

    private string _site = "";
    private bool _unreadable;
    /// <summary>Why the notes could not be read or saved ("" = fine).</summary>
    public string Error { get; private set; } = "";

    private static readonly JsonSerializerOptions Opts = new() { WriteIndented = true };
    private static string PathOf(string site) => Path.Combine(AppState.Sites.SiteFolder(site), "ip_notes.json");

    public static IpNotes Load(string site)
    {
        if (string.IsNullOrWhiteSpace(site)) return new IpNotes();
        var path = PathOf(site);
        var n = new IpNotes();
        var error = "";
        var unreadable = false;
        try
        {
            if (File.Exists(path)) n = JsonSerializer.Deserialize<IpNotes>(File.ReadAllText(path)) ?? n;
            n.Notes ??= new(); n.Ranges ??= new();
        }
        catch (JsonException)
        {
            try
            {
                File.Move(path, Path.ChangeExtension(path, $".damaged-{DateTime.Now:yyyyMMdd-HHmmss}.json"));
                error = $"ip_notes.json of {site} was damaged and has been set aside. Notes start again empty.";
            }
            catch (Exception e) { unreadable = true; error = $"ip_notes.json of {site} is damaged and could not be set aside: {e.Message}"; }
        }
        catch (Exception e) { unreadable = true; error = $"The IP notes of {site} could not be read, so new ones are not saved: {e.Message}"; }
        n._site = site; n._unreadable = unreadable; n.Error = error;
        return n;
    }

    public string NoteAt(string ip) => Notes.TryGetValue(ip, out var n) ? n.Text : "";

    /// <summary>Saves the note when it changed; an empty text removes it.</summary>
    public void SetNote(string ip, string text)
    {
        text = (text ?? "").Trim();
        if (text == NoteAt(ip)) return;
        if (text.Length == 0) Notes.Remove(ip); else Notes[ip] = new IpNote { Text = text, Changed = DateTime.Now };
        Save();
    }

    public void SetRange(string cidr, string text)
    {
        if (string.IsNullOrWhiteSpace(text)) Ranges.Remove(cidr); else Ranges[cidr] = text.Trim();
        Save();
    }

    private void Save()
    {
        if (_site.Length == 0 || _unreadable) return;                           // never write over notes that are there but could not be read
        var path = PathOf(_site);
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(path)!);
            File.WriteAllText(path + ".tmp", JsonSerializer.Serialize(this, Opts));
            File.Move(path + ".tmp", path, true);
            Error = "";
        }
        catch (Exception e) { Error = $"The IP notes of {_site} could not be saved: {e.Message}"; }
    }
}
