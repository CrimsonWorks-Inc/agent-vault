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
                if (line.Length == Limit)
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
            return value;
        }
    }
}
