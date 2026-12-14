using System.Threading.Tasks;

namespace VlessEncSelfTest
{
    internal static partial class Program
    {
        private static Task TestProtocol() { return Task.CompletedTask; }
        private static Task LiveTest(string linkFile, int count) { return Task.CompletedTask; }
    }
}
