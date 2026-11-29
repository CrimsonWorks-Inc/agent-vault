using System.Runtime.CompilerServices;
using System.Text;

namespace AgentVault.Companion;

internal static class StreamLines
{
    internal const int Limit = 65536;

    internal static async IAsyncEnumerable<string?> Read(TextReader reader,
        [EnumeratorCancellation] CancellationToken cancellation = default)
    {
        var buffer = new char[4096];
        var line = new StringBuilder();
        var overflow = false;
        var bytes = 0;
        int length;
        while ((length = await reader.ReadAsync(buffer.AsMemory(), cancellation)) != 0)
        {
            for (var index = 0; index < length; index++)
            {
                var character = buffer[index];
                if (character == '\n')
                {
                    yield return Finish();
                    continue;
                }
                if (overflow) continue;
                bytes += character switch
                {
                    <= '\u007f' => 1,
                    <= '\u07ff' => 2,
                    _ when char.IsLowSurrogate(character) && line.Length > 0 && char.IsHighSurrogate(line[^1]) => 1,
                    _ => 3
                };
                if (bytes > Limit)
                {
                    line.Clear();
                    overflow = true;
                }
                else line.Append(character);
            }
        }
        if (overflow || line.Length > 0) yield return Finish();

        string? Finish()
        {
            var value = overflow ? null : line.ToString().TrimEnd('\r');
            line.Clear();
            overflow = false;
            bytes = 0;
            return value;
        }
    }
}
